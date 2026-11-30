package envelope

import (
	"container/list"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
)

// dkey is the decryption-cache key: the wrapped data key bytes and the
// context digest, plus key ID and version so a header tampered after a
// legitimate decryption cannot ride the cache.
type dkey struct {
	keyID   string
	version uint32
	wrapped string
	digest  [sha256.Size]byte
}

type dEntry struct {
	key       dkey
	plaintext []byte
}

// unwrapCall deduplicates concurrent UnwrapDataKey calls for one dkey.
type unwrapCall struct {
	done      chan struct{}
	plaintext []byte
	err       error
}

// decryptCache caches unwrapped data keys, keyed by wrapped key bytes
// and context digest. Plaintext keys are zeroed on eviction and Close.
type decryptCache struct {
	mu       sync.Mutex
	capacity int
	ll       *list.List // front = most recently used, of *dEntry
	entries  map[dkey]*list.Element
	inflight map[dkey]*unwrapCall
	closed   bool
	stats    Stats
}

func newDecryptCache(capacity int) *decryptCache {
	if capacity < 0 {
		capacity = 0
	}
	return &decryptCache{
		capacity: capacity,
		ll:       list.New(),
		entries:  make(map[dkey]*list.Element),
		inflight: make(map[dkey]*unwrapCall),
	}
}

// unwrap returns the plaintext data key for p, using the cache when
// possible and calling kms.UnwrapDataKey otherwise. KMS failures are
// never cached; a disabled key version surfaces as ErrKeyDisabled, every
// other failure as ErrDecrypt.
func (c *decryptCache) unwrap(ctx context.Context, kms KeyService, p *parsed, digest [sha256.Size]byte) ([]byte, error) {
	k := dkey{keyID: p.keyID, version: p.version, wrapped: string(p.wrapped), digest: digest}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	if el, ok := c.entries[k]; ok {
		c.stats.Hits++
		c.ll.MoveToFront(el)
		pt := el.Value.(*dEntry).plaintext
		c.mu.Unlock()
		return pt, nil
	}
	c.stats.Misses++
	if g, ok := c.inflight[k]; ok {
		c.mu.Unlock()
		select {
		case <-g.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return g.plaintext, g.err
	}
	g := &unwrapCall{done: make(chan struct{})}
	c.inflight[k] = g
	c.mu.Unlock()

	pt, err := kms.UnwrapDataKey(ctx, p.keyID, p.version, p.wrapped)
	var result error
	switch {
	case err == nil:
	case errors.Is(err, ErrKeyDisabled):
		result = err
	default:
		result = fmt.Errorf("%w: unwrap failed", ErrDecrypt)
	}

	c.mu.Lock()
	delete(c.inflight, k)
	c.stats.GenerateCalls++
	if err == nil && !c.closed {
		c.insertLocked(k, pt)
	}
	g.plaintext, g.err = pt, result
	close(g.done)
	c.mu.Unlock()
	return pt, result
}

func (c *decryptCache) insertLocked(k dkey, pt []byte) {
	if el, ok := c.entries[k]; ok {
		zeroBytes(el.Value.(*dEntry).plaintext)
		el.Value = &dEntry{key: k, plaintext: pt}
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(&dEntry{key: k, plaintext: pt})
	c.entries[k] = el
	for c.ll.Len() > c.capacity {
		back := c.ll.Back()
		de := back.Value.(*dEntry)
		c.ll.Remove(back)
		delete(c.entries, de.key)
		zeroBytes(de.plaintext)
		c.stats.Evictions++
	}
}

// Close zeroes every cached plaintext key and rejects further calls.
func (c *decryptCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for k, el := range c.entries {
		zeroBytes(el.Value.(*dEntry).plaintext)
		delete(c.entries, k)
		c.stats.Evictions++
	}
	c.ll.Init()
}

// Stats returns a snapshot of the cache counters.
func (c *decryptCache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}
