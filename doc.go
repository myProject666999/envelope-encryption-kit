// Package envelope implements envelope encryption: messages are encrypted
// with per-context data keys, which are themselves wrapped by a versioned
// master key held by a KeyService.
//
// The public surface has three layers:
//
//   - Envelope seals and opens self-describing ciphertexts (layout version 1).
//   - DataKeyCache caches plaintext data keys for encryption, bounding how
//     many messages, bytes, and how much time a single data key may serve.
//   - Rotator re-wraps ciphertexts to the current master-key version and
//     runs resumable batch re-encryption over a RecordStore.
//
// The KeyService is injected as an interface; this module ships an
// in-process stand-in under the kmsstub subpackage for tests and demos.
//
// Logging and error strings may contain key IDs, key versions, and context
// digests. They never contain plaintext, data keys, wrapped data keys, or
// encryption-context keys/values.
package envelope
