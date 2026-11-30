package envelope

import "errors"

// Sentinel errors. Callers should match them with errors.Is.
var (
	// ErrUnsupportedVersion is returned when the ciphertext's format
	// version byte is not 1. Parsing stops immediately and no cache is
	// touched.
	ErrUnsupportedVersion = errors.New("envelope: unsupported format version")

	// ErrInvalidFlags is returned when the ciphertext's flags byte is
	// non-zero. Parsing stops immediately and no cache is touched.
	ErrInvalidFlags = errors.New("envelope: unsupported flags")

	// ErrDecrypt is the single error returned for every authentication or
	// decryption failure: wrong encryption context, tampered ciphertext,
	// tampered wrapped data key, wrong key ID, or wrong key version. The
	// caller cannot distinguish which check failed.
	ErrDecrypt = errors.New("envelope: decryption failed")

	// ErrKeyDisabled is returned when the ciphertext's key version has
	// been disabled at the key service. It is deliberately distinct from
	// ErrDecrypt because operators need to see it.
	ErrKeyDisabled = errors.New("envelope: key version disabled")

	// ErrNonceReuse is returned when a data key would be used twice with
	// the same nonce (only possible with a broken or test-injected random
	// source). The message is not encrypted.
	ErrNonceReuse = errors.New("envelope: nonce reuse detected")

	// ErrClosed is returned when an operation is attempted on a closed
	// Envelope or cache.
	ErrClosed = errors.New("envelope: closed")

	// ErrRecordConflict is returned by RecordStore.CompareAndSwap when the
	// record was modified by another writer since it was read.
	ErrRecordConflict = errors.New("envelope: record modified concurrently")
)
