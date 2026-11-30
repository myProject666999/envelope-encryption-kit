package envelope

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

// ContextDigest computes the canonical SHA-256 digest of an encryption
// context. Keys are sorted in byte order; each key and each value is
// encoded as a uvarint length followed by its bytes. A nil map and an
// empty map digest identically (the SHA-256 of the empty string).
//
// The digest authenticates the context without revealing it: logs and
// cache keys carry the digest, never the context's keys or values.
func ContextDigest(ec map[string]string) [sha256.Size]byte {
	if len(ec) == 0 {
		return sha256.Sum256(nil)
	}
	keys := make([]string, 0, len(ec))
	for k := range ec {
		keys = append(keys, k)
	}
	sort.Strings(keys) // byte-wise lexicographic order
	h := sha256.New()
	var buf [binary.MaxVarintLen64]byte
	for _, k := range keys {
		n := binary.PutUvarint(buf[:], uint64(len(k)))
		h.Write(buf[:n])
		h.Write([]byte(k))
		v := ec[k]
		n = binary.PutUvarint(buf[:], uint64(len(v)))
		h.Write(buf[:n])
		h.Write([]byte(v))
	}
	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}
