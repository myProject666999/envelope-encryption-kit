package envelope

// zeroBytes overwrites b in place. It is used to erase plaintext data
// keys when their cache entry is evicted or the cache is closed.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
