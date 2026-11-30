package envelope

import (
	"encoding/binary"
	"fmt"
)

// Ciphertext layout, version 1:
//
//	1 byte   format version (1)
//	1 byte   flags (must be 0)
//	2 bytes  key ID length, big-endian
//	N bytes  key ID
//	4 bytes  key version, big-endian
//	2 bytes  wrapped data key length, big-endian
//	M bytes  wrapped data key
//	12 bytes nonce
//	...      ciphertext || 16-byte GCM tag
const (
	formatVersion = 1
	flagsByte     = 0
	nonceSize     = 12
	tagSize       = 16
)

// parsed holds the slices of a decoded ciphertext. All slices alias the
// input buffer.
type parsed struct {
	keyID      string
	version    uint32
	wrapped    []byte
	nonce      []byte
	ciphertext []byte // ciphertext || tag
}

func marshal(keyID string, version uint32, wrapped, nonce, ciphertext []byte) []byte {
	out := make([]byte, 0, 1+1+2+len(keyID)+4+2+len(wrapped)+nonceSize+len(ciphertext))
	var tmp [4]byte
	out = append(out, formatVersion, flagsByte)
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(keyID)))
	out = append(out, tmp[:2]...)
	out = append(out, keyID...)
	binary.BigEndian.PutUint32(tmp[:4], version)
	out = append(out, tmp[:4]...)
	binary.BigEndian.PutUint16(tmp[:2], uint16(len(wrapped)))
	out = append(out, tmp[:2]...)
	out = append(out, wrapped...)
	out = append(out, nonce...)
	out = append(out, ciphertext...)
	return out
}

// parse decodes the envelope header. The version and flags bytes are
// checked first and produce their own distinct errors; anything malformed
// after that is reported as ErrDecrypt.
func parse(data []byte) (*parsed, error) {
	trunc := fmt.Errorf("%w: truncated envelope", ErrDecrypt)
	if len(data) < 2 {
		return nil, trunc
	}
	if data[0] != formatVersion {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedVersion, data[0])
	}
	if data[1] != flagsByte {
		return nil, fmt.Errorf("%w: 0x%02x", ErrInvalidFlags, data[1])
	}
	rest := data[2:]
	if len(rest) < 2 {
		return nil, trunc
	}
	n := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < n {
		return nil, trunc
	}
	p := &parsed{keyID: string(rest[:n])}
	rest = rest[n:]
	if len(rest) < 4 {
		return nil, trunc
	}
	p.version = binary.BigEndian.Uint32(rest)
	rest = rest[4:]
	if len(rest) < 2 {
		return nil, trunc
	}
	n = int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < n {
		return nil, trunc
	}
	p.wrapped = rest[:n]
	rest = rest[n:]
	if len(rest) < nonceSize {
		return nil, trunc
	}
	p.nonce = rest[:nonceSize]
	rest = rest[nonceSize:]
	if len(rest) < tagSize {
		return nil, trunc
	}
	p.ciphertext = rest
	return p, nil
}
