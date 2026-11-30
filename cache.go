package envelope

import (
	"context"
	"crypto/sha256"
	"sync"
	"time"
)

// CacheConfig tunes DataKeyCache. Zero values get defaults: 3 messages
// per key, 60 seconds per key, 1 GiB per key, real clock.
type CacheConfig struct {
	// MaxMessagesPerKey bounds how many messages one data key encrypts.
	MaxMessagesPerKey int
	// MaxKeyAge bounds how long one data key may be reused.
	MaxKeyAge time.Duration
	// MaxBytesPerKey bounds the cumulative plaintext bytes one data key
	// encrypts. A single message larger than this is encrypted with a
	// one-time data key that never enters the cache.
	MaxBytesPerKey int64
	// Clock supplies the current time; injectable for tests.
	Clock func() time.Time
}

func (c CacheConfig) withDefaults() CacheConfig {
	if c.MaxMessagesPerKey <= 0 {
		c.MaxMessagesPerKey = 3
	}
	if c.MaxKeyAge <= 0 {
		c.MaxKeyAge = 60 * time.Second
	}
	if c.MaxBytesPerKey <= 0 {
		c.MaxBytesPerKey = 1 << 30
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	return c
}

type cacheKey struct {
	keyID  string
	digest [sha256.Size]byte
}

type entry struct {
	dk      *DataKey
	uses    int
	bytes   int64
	created time.Time
	refs    int // active handles; key is zeroed only when refs == 0
	evicted bool
	nonces  map[[nonceSize]byte]struct{}
}

func (e *entry) usable(now time.Time, nbytes int64, currentVersion uint32, cfg *CacheConfig) bool {
	if e.evicted {
		return false
	}
	// A key wrapped by a stale master-key version is never served:
	// after rotation, new encryptions must use the new version.
	if e.dk.Version != currentVersion {
		return false
	}
	if e.uses >= cfg.MaxMessagesPerKey {
		return false
	}
	if now.Sub(e.created) >= cfg.MaxKeyAge {
		return false
	}
	if e.bytes+nbytes > cfg.MaxBytesPerKey {
		return false
	}
	return true
}

// genCall deduplicates concurrent GenerateDataKey calls for one cache
// key: the first caller generates, the rest wait on done and share the
// outcome — including failures.
type genCall struct {
	done chan struct{}
	err  error
}

// keyHandle is an acquired data key. entry is nil for one-time keys.
type keyHandle struct {
	dk    *DataKey
	entry *entry
}

// maxEvictedRecords bounds the diagnostic history of evicted key uses.
const maxEvictedRecords = 128

// DataKeyCache is the encryption-side cache of plaintext data keys,
// keyed by (key ID, context digest). It enforces per-key message, byte,
// and age limits, deduplicates concurrent key generation, and zeroes
// plaintext keys on eviction and Close.
type DataKeyCache struct {
	kms KeyService
	cfg CacheConfig

	mu          sync.Mutex
	entries     map[cacheKey]*entry
	inflight    map[cacheKey]*genCall
	closed      bool
	stats       Stats
	evictedUses []int // diagnostic: use counts of recently evicted keys
}

// NewDataKeyCache creates a cache over kms. Envelope creates one
// internally; a standalone cache is useful for tests and diagnostics.
func NewDataKeyCache(kms KeyService, cfg CacheConfig) *DataKeyCache {
	return &DataKeyCache{
		kms:      kms,
		cfg:      cfg.withDefaults(),
		entries:  make(map[cacheKey]*entry),
		inflight: make(map[cacheKey]*genCall),
	}
}

// acquire returns a handle to a data key usable for nbytes of plaintext.
// Concurrent callers for the same cache key share at most one in-flight
// GenerateDataKey call; a failure is delivered to every waiter and
// leaves no cache state behind.
func (c *DataKeyCache) acquire(ctx context.Context, keyID string, digest [sha256.Size]byte, nbytes int64) (*keyHandle, error) {
	// Oversized message: one-time key, never cached, never counted
	// against a cached key.
	if nbytes > c.cfg.MaxBytesPerKey {
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return nil, ErrClosed
		}
		dk, err := c.kms.GenerateDataKey(ctx, keyID)
		c.mu.Lock()
		c.stats.GenerateCalls++
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return &keyHandle{dk: dk}, nil
	}

	// The cache must notice key rotation, so every acquisition learns
	// the current version. This is a cheap metadata read, not a key
	// operation, and is not counted in Stats.GenerateCalls.
	cur, err := c.kms.CurrentVersion(keyID)
	if err != nil {
		return nil, err
	}

	k := cacheKey{keyID: keyID, digest: digest}
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return nil, ErrClosed
		}
		now := c.cfg.Clock()
		if e, ok := c.entries[k]; ok {
			if e.usable(now, nbytes, cur, &c.cfg) {
				e.uses++
				e.bytes += nbytes
				e.refs++
				c.stats.Hits++
				c.mu.Unlock()
				return &keyHandle{dk: e.dk, entry: e}, nil
			}
			delete(c.entries, k)
			c.evictLocked(e)
		}
		c.stats.Misses++
		if g, ok := c.inflight[k]; ok {
			c.mu.Unlock()
			select {
			case <-g.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if g.err != nil {
				return nil, g.err
			}
			continue
		}
		g := &genCall{done: make(chan struct{})}
		c.inflight[k] = g
		c.mu.Unlock()

		dk, err := c.kms.GenerateDataKey(ctx, keyID)

		c.mu.Lock()
		delete(c.inflight, k)
		c.stats.GenerateCalls++
		switch {
		case err != nil:
			// No half-built entry, no use counts; every waiter gets
			// the same error and the next call regenerates.
			g.err = err
			close(g.done)
			c.mu.Unlock()
			return nil, err
		case c.closed:
			g.err = ErrClosed
			zeroBytes(dk.Plaintext)
			close(g.done)
			c.mu.Unlock()
			return nil, ErrClosed
		default:
			e := &entry{
				dk:      dk,
				uses:    1,
				bytes:   nbytes,
				created: c.cfg.Clock(),
				refs:    1,
				nonces:  make(map[[nonceSize]byte]struct{}),
			}
			c.entries[k] = e
			close(g.done)
			c.mu.Unlock()
			return &keyHandle{dk: dk, entry: e}, nil
		}
	}
}

// release returns a handle acquired from acquire. One-time keys are
// zeroed immediately; cached keys are zeroed when the last reference of
// an evicted entry goes away.
func (c *DataKeyCache) release(h *keyHandle) {
	if h == nil {
		return
	}
	if h.entry == nil {
		zeroBytes(h.dk.Plaintext)
		return
	}
	c.mu.Lock()
	h.entry.refs--
	if h.entry.refs == 0 && h.entry.evicted {
		zeroBytes(h.entry.dk.Plaintext)
	}
	c.mu.Unlock()
}

// registerNonce records nonce as used by e's data key, returning false
// if it was already used.
func (c *DataKeyCache) registerNonce(e *entry, nonce [nonceSize]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, dup := e.nonces[nonce]; dup {
		return false
	}
	e.nonces[nonce] = struct{}{}
	return true
}

// evictLocked marks e evicted and zeroes its key once no handle uses it.
func (c *DataKeyCache) evictLocked(e *entry) {
	e.evicted = true
	c.stats.Evictions++
	if len(c.evictedUses) >= maxEvictedRecords {
		c.evictedUses = c.evictedUses[1:]
	}
	c.evictedUses = append(c.evictedUses, e.uses)
	if e.refs == 0 {
		zeroBytes(e.dk.Plaintext)
	}
}

// Close evicts every entry. Entries still referenced by in-flight
// operations are zeroed when released; operations that have not acquired
// a key yet fail with ErrClosed.
func (c *DataKeyCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	for k, e := range c.entries {
		delete(c.entries, k)
		c.evictLocked(e)
	}
}

// Stats returns a snapshot of the cache counters.
func (c *DataKeyCache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// KeyUseStats returns the message counts of live and recently evicted
// data keys. It is a diagnostics and testing aid; it contains no key
// material.
func (c *DataKeyCache) KeyUseStats() (live, evicted []int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		live = append(live, e.uses)
	}
	return live, append([]int(nil), c.evictedUses...)
}
