package envelope

// Stats is a read-only snapshot of cache counters. It contains no key
// material of any kind.
type Stats struct {
	// Hits is the number of acquisitions served by a usable cached key.
	Hits int64
	// Misses is the number of acquisitions that found no usable cached
	// key and had to generate (or wait for) one.
	Misses int64
	// GenerateCalls is the number of upstream key-service calls made by
	// this cache: GenerateDataKey calls for the encryption cache,
	// UnwrapDataKey calls for the decryption cache.
	GenerateCalls int64
	// Evictions is the number of entries evicted, including entries
	// dropped when the cache was closed.
	Evictions int64
}
