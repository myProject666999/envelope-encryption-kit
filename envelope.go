package envelope

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
)

const defaultDecryptCacheCapacity = 1024

var discardLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// Envelope seals and opens self-describing ciphertexts (layout version
// 1) with AES-256-GCM. Data keys come from an injected KeyService and are
// cached on both sides: a DataKeyCache for encryption and an LRU for
// decryption.
type Envelope struct {
	kms    KeyService
	cache  *DataKeyCache
	dcache *decryptCache
	rand   io.Reader
	logger *slog.Logger
}

// Option configures an Envelope.
type Option func(*Envelope)

// WithCacheConfig configures the encryption-side data-key cache.
func WithCacheConfig(cfg CacheConfig) Option {
	return func(e *Envelope) { e.cache = NewDataKeyCache(e.kms, cfg) }
}

// WithRand sets the randomness source for nonces (crypto/rand by
// default). Tests inject fixed bytes to exercise nonce-reuse detection.
func WithRand(r io.Reader) Option {
	return func(e *Envelope) {
		if r != nil {
			e.rand = r
		}
	}
}

// WithLogger sets the logger. Only key IDs, key versions, context
// digests, and byte counts are ever logged — never plaintext, data keys,
// wrapped keys, or context keys/values.
func WithLogger(l *slog.Logger) Option {
	return func(e *Envelope) {
		if l != nil {
			e.logger = l
		}
	}
}

// WithDecryptCacheCapacity sets the maximum number of unwrapped data
// keys kept for decryption.
func WithDecryptCacheCapacity(n int) Option {
	return func(e *Envelope) { e.dcache = newDecryptCache(n) }
}

// New creates an Envelope over kms.
func New(kms KeyService, opts ...Option) *Envelope {
	e := &Envelope{
		kms:    kms,
		rand:   rand.Reader,
		logger: discardLogger,
	}
	e.cache = NewDataKeyCache(kms, CacheConfig{})
	e.dcache = newDecryptCache(defaultDecryptCacheCapacity)
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// Cache returns the encryption-side data-key cache.
func (e *Envelope) Cache() *DataKeyCache { return e.cache }

// DecryptCacheStats returns a snapshot of the decryption-side cache
// counters.
func (e *Envelope) DecryptCacheStats() Stats { return e.dcache.Stats() }

// Close closes both caches, zeroing every cached plaintext data key.
func (e *Envelope) Close() error {
	e.cache.Close()
	e.dcache.Close()
	return nil
}

// Seal encrypts plaintext under a data key for keyID, authenticating
// encCtx without encrypting it. The same context map must be supplied to
// Open.
func (e *Envelope) Seal(ctx context.Context, keyID string, encCtx map[string]string, plaintext []byte) ([]byte, error) {
	digest := ContextDigest(encCtx)
	h, err := e.cache.acquire(ctx, keyID, digest, int64(len(plaintext)))
	if err != nil {
		return nil, err
	}
	defer e.cache.release(h)

	var nonce [nonceSize]byte
	if _, err := io.ReadFull(e.rand, nonce[:]); err != nil {
		return nil, fmt.Errorf("envelope: read nonce: %w", err)
	}
	if h.entry != nil && !e.cache.registerNonce(h.entry, nonce) {
		e.logDebug("envelope: nonce reuse refused", "key_id", keyID, "context_digest", digestHex(digest))
		return nil, ErrNonceReuse
	}
	out, err := sealWithKey(keyID, h.dk, digest, nonce[:], plaintext)
	if err != nil {
		return nil, err
	}
	e.logDebug("envelope: sealed",
		"key_id", keyID,
		"key_version", h.dk.Version,
		"context_digest", digestHex(digest),
		"plaintext_bytes", len(plaintext))
	return out, nil
}

// Open decrypts a ciphertext produced by Seal. encCtx must be identical
// to the one used at seal time. All authentication failures — wrong
// context, tampered ciphertext, tampered wrapped key, wrong key ID or
// version — return ErrDecrypt indistinguishably; a disabled key version
// returns ErrKeyDisabled.
func (e *Envelope) Open(ctx context.Context, encCtx map[string]string, data []byte) ([]byte, error) {
	p, err := parse(data)
	if err != nil {
		return nil, err
	}
	digest := ContextDigest(encCtx)
	key, err := e.dcache.unwrap(ctx, e.kms, p, digest)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid data key", ErrDecrypt)
	}
	pt, err := aead.Open(nil, p.nonce, p.ciphertext, aad(digest))
	if err != nil {
		e.logDebug("envelope: open failed",
			"key_id", p.keyID,
			"key_version", p.version,
			"context_digest", digestHex(digest))
		return nil, ErrDecrypt
	}
	return pt, nil
}

// sealFresh encrypts with a brand-new data key, bypassing the cache. It
// backs Rotator.Reencrypt.
func (e *Envelope) sealFresh(ctx context.Context, keyID string, encCtx map[string]string, plaintext []byte) ([]byte, error) {
	dk, err := e.kms.GenerateDataKey(ctx, keyID)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(dk.Plaintext)
	digest := ContextDigest(encCtx)
	var nonce [nonceSize]byte
	if _, err := io.ReadFull(e.rand, nonce[:]); err != nil {
		return nil, fmt.Errorf("envelope: read nonce: %w", err)
	}
	return sealWithKey(keyID, dk, digest, nonce[:], plaintext)
}

func sealWithKey(keyID string, dk *DataKey, digest [sha256.Size]byte, nonce, plaintext []byte) ([]byte, error) {
	aead, err := newAEAD(dk.Plaintext)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, plaintext, aad(digest))
	return marshal(keyID, dk.Version, dk.Wrapped, nonce, ct), nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("envelope: data key: %w", err)
	}
	return cipher.NewGCM(block)
}

// aad is the additional authenticated data: the format version byte
// followed by the context digest.
func aad(digest [sha256.Size]byte) []byte {
	a := make([]byte, 1+sha256.Size)
	a[0] = formatVersion
	copy(a[1:], digest[:])
	return a
}

func digestHex(digest [sha256.Size]byte) string {
	return hex.EncodeToString(digest[:])
}

func (e *Envelope) logDebug(msg string, args ...any) {
	e.logger.Debug(msg, args...)
}
