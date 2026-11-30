// Package kmsstub is an in-process KeyService stand-in for tests and
// demos. Master keys are versioned per key ID; wrapping is AES-256-GCM
// under the master key of a specific version (12-byte nonce, so a
// wrapped 32-byte data key is 60 bytes).
//
// The stub supports fault injection, call counting, barriers that block
// calls until a test releases them, and injectable data-key generation
// and randomness.
package kmsstub

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"sync"

	envelope "envelope-encryption-kit"
)

const (
	masterKeySize = 32
	dataKeySize   = 32
	nonceSize     = 12
	tagSize       = 16
)

type versionState struct {
	master          []byte
	disabled        bool
	pendingDeletion bool
}

type keyState struct {
	current  uint32
	versions map[uint32]*versionState
}

// CallCounts records how many times each operation was invoked.
type CallCounts struct {
	Generate int
	Unwrap   int
	Rewrap   int
}

// KMS is an in-process envelope.KeyService with test hooks. It is safe
// for concurrent use.
type KMS struct {
	mu         sync.Mutex
	rand       io.Reader
	dataKeyGen func() ([]byte, error)
	keys       map[string]*keyState

	failGenerate error
	failUnwrap   error
	failRewrap   error
	barGenerate  *Barrier
	barUnwrap    *Barrier
	barRewrap    *Barrier
	calls        CallCounts
}

// Option configures a KMS.
type Option func(*KMS)

// WithRand sets the randomness source for master keys, data keys, and
// wrap nonces (crypto/rand by default).
func WithRand(r io.Reader) Option {
	return func(k *KMS) {
		if r != nil {
			k.rand = r
		}
	}
}

// WithDataKeyGenerator overrides data-key generation. The returned slice
// is used (and later zeroed by cache eviction) as-is.
func WithDataKeyGenerator(f func() ([]byte, error)) Option {
	return func(k *KMS) { k.dataKeyGen = f }
}

// New creates an empty KMS. Add keys with AddKey.
func New(opts ...Option) *KMS {
	k := &KMS{rand: rand.Reader, keys: make(map[string]*keyState)}
	for _, o := range opts {
		o(k)
	}
	return k
}

// AddKey creates keyID with master-key version 1.
func (k *KMS) AddKey(keyID string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if _, ok := k.keys[keyID]; ok {
		return fmt.Errorf("kmsstub: key %q already exists", keyID)
	}
	master := make([]byte, masterKeySize)
	if _, err := io.ReadFull(k.rand, master); err != nil {
		return fmt.Errorf("kmsstub: generate master key: %w", err)
	}
	k.keys[keyID] = &keyState{
		current:  1,
		versions: map[uint32]*versionState{1: {master: master}},
	}
	return nil
}

// Rotate creates a new master-key version and makes it current. Old
// versions keep working until disabled.
func (k *KMS) Rotate(keyID string) (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ks, ok := k.keys[keyID]
	if !ok {
		return 0, fmt.Errorf("kmsstub: unknown key %q", keyID)
	}
	master := make([]byte, masterKeySize)
	if _, err := io.ReadFull(k.rand, master); err != nil {
		return 0, fmt.Errorf("kmsstub: generate master key: %w", err)
	}
	ks.current++
	ks.versions[ks.current] = &versionState{master: master}
	return ks.current, nil
}

// DisableVersion marks a version unusable: unwrapping or re-wrapping
// with it fails with an error matching envelope.ErrKeyDisabled.
func (k *KMS) DisableVersion(keyID string, version uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, err := k.versionLocked(keyID, version)
	if err != nil {
		return err
	}
	v.disabled = true
	return nil
}

// ScheduleDeletion marks a version for deletion. The stub records the
// intent only; an actual deployment would delete the master key after a
// grace period. Use PendingDeletion to inspect the mark.
func (k *KMS) ScheduleDeletion(keyID string, version uint32) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, err := k.versionLocked(keyID, version)
	if err != nil {
		return err
	}
	v.pendingDeletion = true
	return nil
}

// PendingDeletion reports whether a version is marked for deletion.
func (k *KMS) PendingDeletion(keyID string, version uint32) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, err := k.versionLocked(keyID, version)
	return err == nil && v.pendingDeletion
}

// SetGenerateFault makes GenerateDataKey fail with err (nil clears).
func (k *KMS) SetGenerateFault(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failGenerate = err
}

// SetUnwrapFault makes UnwrapDataKey fail with err (nil clears).
func (k *KMS) SetUnwrapFault(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failUnwrap = err
}

// SetRewrapFault makes RewrapDataKey fail with err (nil clears).
func (k *KMS) SetRewrapFault(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.failRewrap = err
}

// SetGenerateBarrier blocks GenerateDataKey calls on b (nil clears).
func (k *KMS) SetGenerateBarrier(b *Barrier) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.barGenerate = b
}

// SetUnwrapBarrier blocks UnwrapDataKey calls on b (nil clears).
func (k *KMS) SetUnwrapBarrier(b *Barrier) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.barUnwrap = b
}

// SetRewrapBarrier blocks RewrapDataKey calls on b (nil clears).
func (k *KMS) SetRewrapBarrier(b *Barrier) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.barRewrap = b
}

// Calls returns the per-operation invocation counts.
func (k *KMS) Calls() CallCounts {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.calls
}

func (k *KMS) versionLocked(keyID string, version uint32) (*versionState, error) {
	ks, ok := k.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("kmsstub: unknown key %q", keyID)
	}
	v, ok := ks.versions[version]
	if !ok {
		return nil, fmt.Errorf("kmsstub: key %q has no version %d", keyID, version)
	}
	return v, nil
}

func disabledErr(keyID string, version uint32) error {
	return fmt.Errorf("kmsstub: %w: key %q version %d", envelope.ErrKeyDisabled, keyID, version)
}

// hooks returns the barrier and fault configured for an operation and
// counts the call.
func (k *KMS) hooks(op string) (*Barrier, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch op {
	case "generate":
		k.calls.Generate++
		return k.barGenerate, k.failGenerate
	case "unwrap":
		k.calls.Unwrap++
		return k.barUnwrap, k.failUnwrap
	default:
		k.calls.Rewrap++
		return k.barRewrap, k.failRewrap
	}
}

// GenerateDataKey implements envelope.KeyService.
func (k *KMS) GenerateDataKey(ctx context.Context, keyID string) (*envelope.DataKey, error) {
	bar, fault := k.hooks("generate")
	if bar != nil {
		if err := bar.Wait(ctx); err != nil {
			return nil, err
		}
	}
	if fault != nil {
		return nil, fault
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	ks, ok := k.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("kmsstub: unknown key %q", keyID)
	}
	v := ks.versions[ks.current]
	if v.disabled {
		return nil, disabledErr(keyID, ks.current)
	}
	var dk []byte
	if k.dataKeyGen != nil {
		var err error
		dk, err = k.dataKeyGen()
		if err != nil {
			return nil, fmt.Errorf("kmsstub: generate data key: %w", err)
		}
	} else {
		dk = make([]byte, dataKeySize)
		if _, err := io.ReadFull(k.rand, dk); err != nil {
			return nil, fmt.Errorf("kmsstub: generate data key: %w", err)
		}
	}
	wrapped, err := wrap(k.rand, v.master, dk)
	if err != nil {
		return nil, err
	}
	return &envelope.DataKey{Plaintext: dk, Wrapped: wrapped, Version: ks.current}, nil
}

// UnwrapDataKey implements envelope.KeyService.
func (k *KMS) UnwrapDataKey(ctx context.Context, keyID string, version uint32, wrapped []byte) ([]byte, error) {
	bar, fault := k.hooks("unwrap")
	if bar != nil {
		if err := bar.Wait(ctx); err != nil {
			return nil, err
		}
	}
	if fault != nil {
		return nil, fault
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	v, err := k.versionLocked(keyID, version)
	if err != nil {
		return nil, err
	}
	if v.disabled {
		return nil, disabledErr(keyID, version)
	}
	pt, err := unwrap(v.master, wrapped)
	if err != nil {
		return nil, fmt.Errorf("kmsstub: unwrap key %q version %d: %w", keyID, version, err)
	}
	return pt, nil
}

// RewrapDataKey implements envelope.KeyService.
func (k *KMS) RewrapDataKey(ctx context.Context, keyID string, version uint32, wrapped []byte) ([]byte, uint32, error) {
	bar, fault := k.hooks("rewrap")
	if bar != nil {
		if err := bar.Wait(ctx); err != nil {
			return nil, 0, err
		}
	}
	if fault != nil {
		return nil, 0, fault
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	ks, ok := k.keys[keyID]
	if !ok {
		return nil, 0, fmt.Errorf("kmsstub: unknown key %q", keyID)
	}
	old, ok := ks.versions[version]
	if !ok {
		return nil, 0, fmt.Errorf("kmsstub: key %q has no version %d", keyID, version)
	}
	if old.disabled {
		return nil, 0, disabledErr(keyID, version)
	}
	cur := ks.versions[ks.current]
	if cur.disabled {
		return nil, 0, disabledErr(keyID, ks.current)
	}
	pt, err := unwrap(old.master, wrapped)
	if err != nil {
		return nil, 0, fmt.Errorf("kmsstub: rewrap key %q version %d: %w", keyID, version, err)
	}
	out, err := wrap(k.rand, cur.master, pt)
	if err != nil {
		return nil, 0, err
	}
	return out, ks.current, nil
}

// CurrentVersion implements envelope.KeyService.
func (k *KMS) CurrentVersion(keyID string) (uint32, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	ks, ok := k.keys[keyID]
	if !ok {
		return 0, fmt.Errorf("kmsstub: unknown key %q", keyID)
	}
	return ks.current, nil
}

// wrap encrypts plaintext under master: nonce || ciphertext || tag.
func wrap(r io.Reader, master, plaintext []byte) ([]byte, error) {
	aead, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, fmt.Errorf("kmsstub: read nonce: %w", err)
	}
	out := append([]byte{}, nonce...)
	return append(out, aead.Seal(nil, nonce, plaintext, nil)...), nil
}

func unwrap(master, wrapped []byte) ([]byte, error) {
	if len(wrapped) < nonceSize+tagSize {
		return nil, fmt.Errorf("kmsstub: wrapped key too short (%d bytes)", len(wrapped))
	}
	aead, err := newGCM(master)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, wrapped[:nonceSize], wrapped[nonceSize:], nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("kmsstub: master key: %w", err)
	}
	return cipher.NewGCM(block)
}
