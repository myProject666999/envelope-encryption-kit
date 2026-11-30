package envelope

import "context"

// DataKey is a freshly generated data key together with its wrapped form
// and the master-key version that wrapped it.
type DataKey struct {
	Plaintext []byte // 32 bytes for AES-256
	Wrapped   []byte
	Version   uint32
}

// KeyService is the master-key service. It is injected into Envelope and
// Rotator; the kmsstub subpackage provides an in-process implementation
// for tests and demos.
//
// Implementations must return an error matching ErrKeyDisabled when asked
// to use a disabled key version.
type KeyService interface {
	// GenerateDataKey creates a new data key and wraps it with the
	// current version of keyID's master key.
	GenerateDataKey(ctx context.Context, keyID string) (*DataKey, error)

	// UnwrapDataKey reverses the wrapping produced by GenerateDataKey or
	// RewrapDataKey under the given key version.
	UnwrapDataKey(ctx context.Context, keyID string, version uint32, wrapped []byte) ([]byte, error)

	// RewrapDataKey unwraps with the given version and re-wraps with the
	// current version, returning the new wrapped bytes and version.
	RewrapDataKey(ctx context.Context, keyID string, version uint32, wrapped []byte) (rewrapped []byte, newVersion uint32, err error)

	// CurrentVersion reports the key version that new wrappings use.
	CurrentVersion(keyID string) (uint32, error)
}
