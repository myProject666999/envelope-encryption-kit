package envelope_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	envelope "envelope-encryption-kit"
	"envelope-encryption-kit/kmsstub"
)

var bg = context.Background()

func newKMS(t *testing.T, keyIDs ...string) *kmsstub.KMS {
	t.Helper()
	k := kmsstub.New()
	for _, id := range keyIDs {
		if err := k.AddKey(id); err != nil {
			t.Fatalf("AddKey(%q): %v", id, err)
		}
	}
	return k
}

func seal(t *testing.T, e *envelope.Envelope, keyID string, ec map[string]string, msg string) []byte {
	t.Helper()
	ct, err := e.Seal(bg, keyID, ec, []byte(msg))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return ct
}

func headerVersion(t *testing.T, ct []byte) uint32 {
	t.Helper()
	kidLen := int(binary.BigEndian.Uint16(ct[2:4]))
	off := 4 + kidLen
	return binary.BigEndian.Uint32(ct[off : off+4])
}

func nonceOffset(t *testing.T, ct []byte) int {
	t.Helper()
	kidLen := int(binary.BigEndian.Uint16(ct[2:4]))
	off := 4 + kidLen + 4
	wLen := int(binary.BigEndian.Uint16(ct[off : off+2]))
	return off + 2 + wLen
}

type fixedRand struct{ b byte }

func (f fixedRand) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = f.b
	}
	return len(p), nil
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestSealLayout(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	ct := seal(t, e, "orders-master", nil, "hello")
	if len(ct) != 116 {
		t.Fatalf("5-byte plaintext sealed to %d bytes, want 116", len(ct))
	}
	if ct[0] != 1 {
		t.Fatalf("format version byte = %d, want 1", ct[0])
	}
	if ct[1] != 0 {
		t.Fatalf("flags byte = %d, want 0", ct[1])
	}
	if got := int(binary.BigEndian.Uint16(ct[2:4])); got != 13 {
		t.Fatalf("key ID length = %d, want 13", got)
	}
	if got := string(ct[4:17]); got != "orders-master" {
		t.Fatalf("key ID = %q, want orders-master", got)
	}
	if v := headerVersion(t, ct); v != 1 {
		t.Fatalf("key version = %d, want 1", v)
	}
	off := 4 + 13 + 4
	if got := int(binary.BigEndian.Uint16(ct[off : off+2])); got != 60 {
		t.Fatalf("wrapped data key length = %d, want 60", got)
	}

	ct0 := seal(t, e, "orders-master", nil, "")
	if len(ct0) != 111 {
		t.Fatalf("empty plaintext sealed to %d bytes, want 111", len(ct0))
	}
}

func TestOpenRejectsBadVersionAndFlags(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()
	ct := seal(t, e, "orders-master", nil, "data")

	statsBefore := e.Cache().Stats()
	dstatsBefore := e.DecryptCacheStats()
	callsBefore := k.Calls()

	badV := bytes.Clone(ct)
	badV[0] = 2
	if _, err := e.Open(bg, nil, badV); !errors.Is(err, envelope.ErrUnsupportedVersion) {
		t.Fatalf("version 2: got %v, want ErrUnsupportedVersion", err)
	}

	badF := bytes.Clone(ct)
	badF[1] = 1
	if _, err := e.Open(bg, nil, badF); !errors.Is(err, envelope.ErrInvalidFlags) {
		t.Fatalf("flags 1: got %v, want ErrInvalidFlags", err)
	}

	if got := e.Cache().Stats(); got != statsBefore {
		t.Fatalf("encrypt cache touched: %+v != %+v", got, statsBefore)
	}
	if got := e.DecryptCacheStats(); got != dstatsBefore {
		t.Fatalf("decrypt cache touched: %+v != %+v", got, dstatsBefore)
	}
	if got := k.Calls(); got != callsBefore {
		t.Fatalf("KMS called: %+v != %+v", got, callsBefore)
	}
}

func TestContextDigestVectors(t *testing.T) {
	cases := []struct {
		ec   map[string]string
		want string // first 16 hex chars
	}{
		{map[string]string{"tenant": "t1", "table": "orders"}, "7d2f0819dcb81ca8"},
		{map[string]string{"a": "b,c=d"}, "c06132e8c0830791"},
		{map[string]string{"a": "b", "c": "d"}, "bb754a3324bf1758"},
		{nil, "e3b0c44298fc1c14"},
		{map[string]string{}, "e3b0c44298fc1c14"},
	}
	for i, c := range cases {
		got := hex.EncodeToString(func() []byte { d := envelope.ContextDigest(c.ec); return d[:] }())
		if got[:16] != c.want {
			t.Errorf("case %d: digest %s..., want %s...", i, got[:16], c.want)
		}
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	ec := map[string]string{"tenant": "t1", "table": "orders"}
	ct := seal(t, e, "orders-master", ec, "secret-data")
	pt, err := e.Open(bg, ec, ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(pt) != "secret-data" {
		t.Fatalf("round trip got %q", pt)
	}

	// nil and empty contexts are interchangeable.
	ct2 := seal(t, e, "orders-master", nil, "x")
	if _, err := e.Open(bg, map[string]string{}, ct2); err != nil {
		t.Fatalf("nil-sealed, empty-opened: %v", err)
	}
}

func TestConcurrentSealSharesKeys(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	const n = 8
	start := make(chan struct{})
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := e.Seal(bg, "orders-master", nil, []byte("msg"))
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
	}

	if got := k.Calls().Generate; got != 3 {
		t.Fatalf("GenerateDataKey calls = %d, want 3", got)
	}
	live, evicted := e.Cache().KeyUseStats()
	all := append(append([]int{}, live...), evicted...)
	sort.Ints(all)
	if fmt.Sprint(all) != "[2 3 3]" {
		t.Fatalf("per-key message counts = %v, want [2 3 3]", all)
	}
}

func TestKeyExpiry(t *testing.T) {
	k := newKMS(t, "orders-master")
	clock := &fakeClock{t: time.Unix(1700000000, 0)}
	e := envelope.New(k, envelope.WithCacheConfig(envelope.CacheConfig{
		Clock:             clock.Now,
		MaxKeyAge:         60 * time.Second,
		MaxMessagesPerKey: 100,
	}))
	defer e.Close()

	seal(t, e, "orders-master", nil, "a")
	seal(t, e, "orders-master", nil, "b")
	if got := k.Calls().Generate; got != 1 {
		t.Fatalf("generate calls = %d, want 1", got)
	}

	clock.Advance(61 * time.Second)
	seal(t, e, "orders-master", nil, "c")
	if got := k.Calls().Generate; got != 2 {
		t.Fatalf("generate calls after clock advance = %d, want 2", got)
	}
	if got := e.Cache().Stats().Evictions; got != 1 {
		t.Fatalf("evictions = %d, want 1", got)
	}
}

func TestMaxMessagesPerKey(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k) // default: 3 messages per key
	defer e.Close()

	for i := 0; i < 4; i++ {
		seal(t, e, "orders-master", nil, "m")
	}
	if got := k.Calls().Generate; got != 2 {
		t.Fatalf("generate calls = %d, want 2", got)
	}
	live, evicted := e.Cache().KeyUseStats()
	if fmt.Sprint(live) != "[1]" || fmt.Sprint(evicted) != "[3]" {
		t.Fatalf("live %v evicted %v, want [1] and [3]", live, evicted)
	}
}

func TestByteLimitAndOneTimeKey(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k, envelope.WithCacheConfig(envelope.CacheConfig{
		MaxBytesPerKey:    10,
		MaxMessagesPerKey: 100,
	}))
	defer e.Close()

	seal(t, e, "orders-master", nil, "123456") // 6 bytes, key 1
	seal(t, e, "orders-master", nil, "1234")   // 4 bytes, still key 1 (6+4 <= 10)
	if got := k.Calls().Generate; got != 1 {
		t.Fatalf("generate calls = %d, want 1", got)
	}
	seal(t, e, "orders-master", nil, "x") // 10+1 > 10: new key
	if got := k.Calls().Generate; got != 2 {
		t.Fatalf("generate calls = %d, want 2", got)
	}

	// A message larger than the limit uses a one-time key: not cached,
	// not counted against the cached key.
	seal(t, e, "orders-master", nil, "12345678901") // 11 bytes, one-time
	if got := k.Calls().Generate; got != 3 {
		t.Fatalf("generate calls = %d, want 3", got)
	}
	live, evicted := e.Cache().KeyUseStats()
	if fmt.Sprint(live) != "[1]" {
		t.Fatalf("live uses = %v, want [1] (one-time key must not be cached)", live)
	}
	seal(t, e, "orders-master", nil, "y") // cached key 2 again
	live, _ = e.Cache().KeyUseStats()
	if fmt.Sprint(live) != "[2]" || fmt.Sprint(evicted) != "[2]" {
		t.Fatalf("live %v evicted %v, want [2] and [2]", live, evicted)
	}
}

func TestDecryptCacheHits(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()
	ct := seal(t, e, "orders-master", nil, "payload")

	for i := 0; i < 5; i++ {
		if _, err := e.Open(bg, nil, ct); err != nil {
			t.Fatalf("Open %d: %v", i, err)
		}
	}
	if got := k.Calls().Unwrap; got != 1 {
		t.Fatalf("unwrap calls = %d, want 1", got)
	}
	st := e.DecryptCacheStats()
	if st.Hits != 4 || st.Misses != 1 {
		t.Fatalf("decrypt cache stats = %+v, want 4 hits 1 miss", st)
	}
}

// unwrapSpy records the plaintext slices the KMS returns so tests can
// observe zeroing.
type unwrapSpy struct {
	inner envelope.KeyService
	mu    sync.Mutex
	seen  [][]byte
}

func (s *unwrapSpy) GenerateDataKey(ctx context.Context, keyID string) (*envelope.DataKey, error) {
	return s.inner.GenerateDataKey(ctx, keyID)
}

func (s *unwrapSpy) UnwrapDataKey(ctx context.Context, keyID string, version uint32, wrapped []byte) ([]byte, error) {
	b, err := s.inner.UnwrapDataKey(ctx, keyID, version, wrapped)
	if err == nil {
		s.mu.Lock()
		s.seen = append(s.seen, b)
		s.mu.Unlock()
	}
	return b, err
}

func (s *unwrapSpy) RewrapDataKey(ctx context.Context, keyID string, version uint32, wrapped []byte) ([]byte, uint32, error) {
	return s.inner.RewrapDataKey(ctx, keyID, version, wrapped)
}

func (s *unwrapSpy) CurrentVersion(keyID string) (uint32, error) {
	return s.inner.CurrentVersion(keyID)
}

func (s *unwrapSpy) last() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seen[len(s.seen)-1]
}

func TestDecryptCacheZeroesOnClose(t *testing.T) {
	k := newKMS(t, "orders-master")
	spy := &unwrapSpy{inner: k}
	e := envelope.New(spy)
	ct := seal(t, e, "orders-master", nil, "data")
	if _, err := e.Open(bg, nil, ct); err != nil {
		t.Fatalf("Open: %v", err)
	}
	held := spy.last()
	if allZero(held) {
		t.Fatal("unwrapped key is zero before close")
	}
	e.Close()
	if !allZero(held) {
		t.Fatal("unwrapped key not zeroed on close")
	}
}

func TestDecryptCacheZeroesOnEviction(t *testing.T) {
	k := newKMS(t, "orders-master")
	spy := &unwrapSpy{inner: k}
	e := envelope.New(spy, envelope.WithDecryptCacheCapacity(1))
	defer e.Close()

	ct1 := seal(t, e, "orders-master", nil, "one")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}
	ct2 := seal(t, e, "orders-master", nil, "two") // different wrapped key

	if _, err := e.Open(bg, nil, ct1); err != nil {
		t.Fatalf("Open ct1: %v", err)
	}
	first := spy.last()
	if _, err := e.Open(bg, nil, ct2); err != nil {
		t.Fatalf("Open ct2: %v", err)
	}
	if !allZero(first) {
		t.Fatal("evicted unwrapped key not zeroed")
	}
	if allZero(spy.last()) {
		t.Fatal("live unwrapped key must not be zeroed")
	}
}

func TestEncryptCacheZeroesOnEvictionAndClose(t *testing.T) {
	var generated [][]byte
	k := kmsstub.New(kmsstub.WithDataKeyGenerator(func() ([]byte, error) {
		b := bytes.Repeat([]byte{byte(len(generated) + 1)}, 32)
		generated = append(generated, b)
		return b, nil
	}))
	if err := k.AddKey("orders-master"); err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Unix(1700000000, 0)}
	e := envelope.New(k, envelope.WithCacheConfig(envelope.CacheConfig{
		Clock:             clock.Now,
		MaxKeyAge:         60 * time.Second,
		MaxMessagesPerKey: 100,
	}))

	seal(t, e, "orders-master", nil, "a") // generated[0]
	clock.Advance(61 * time.Second)
	seal(t, e, "orders-master", nil, "b") // evicts key 1, generates key 2
	if !allZero(generated[0]) {
		t.Fatal("evicted data key not zeroed")
	}
	if allZero(generated[1]) {
		t.Fatal("live data key must not be zeroed")
	}
	e.Close()
	if !allZero(generated[1]) {
		t.Fatal("data key not zeroed on close")
	}
}

func TestNonceReuse(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k, envelope.WithRand(fixedRand{0xAB}))
	defer e.Close()

	if _, err := e.Seal(bg, "orders-master", nil, []byte("one")); err != nil {
		t.Fatalf("first Seal: %v", err)
	}
	if _, err := e.Seal(bg, "orders-master", nil, []byte("two")); !errors.Is(err, envelope.ErrNonceReuse) {
		t.Fatalf("second Seal with same nonce: got %v, want ErrNonceReuse", err)
	}
}

func TestUnifiedDecryptErrors(t *testing.T) {
	k := newKMS(t, "orders-master", "orders-backup")
	e := envelope.New(k)
	defer e.Close()
	ec := map[string]string{"a": "b"}
	ct := seal(t, e, "orders-master", ec, "payload")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}

	// Wrong encryption context.
	if _, err := e.Open(bg, map[string]string{"a": "c"}, ct); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("wrong context: got %v, want ErrDecrypt", err)
	}
	// One flipped bit in the ciphertext body.
	tampered := bytes.Clone(ct)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := e.Open(bg, ec, tampered); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("tampered ciphertext: got %v, want ErrDecrypt", err)
	}
	// One flipped bit in the wrapped data key.
	tamperedW := bytes.Clone(ct)
	tamperedW[23] ^= 0x01 // first byte of the wrapped key
	if _, err := e.Open(bg, ec, tamperedW); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("tampered wrapped key: got %v, want ErrDecrypt", err)
	}
	// Header key version changed to another existing version.
	tamperedV := bytes.Clone(ct)
	binary.BigEndian.PutUint32(tamperedV[17:21], 2)
	if _, err := e.Open(bg, ec, tamperedV); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("tampered version: got %v, want ErrDecrypt", err)
	}
	// Header key ID changed to another existing key (same length).
	tamperedK := bytes.Clone(ct)
	copy(tamperedK[4:17], "orders-backup")
	if _, err := e.Open(bg, ec, tamperedK); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("tampered key ID: got %v, want ErrDecrypt", err)
	}
	// None of these may be mistaken for a disabled key.
	for _, c := range [][]byte{tampered, tamperedW, tamperedV, tamperedK} {
		if _, err := e.Open(bg, ec, c); errors.Is(err, envelope.ErrKeyDisabled) {
			t.Fatal("tampered ciphertext reported as ErrKeyDisabled")
		}
	}
}

func TestDisabledVersion(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()
	ct := seal(t, e, "orders-master", nil, "data")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}
	if err := k.DisableVersion("orders-master", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Open(bg, nil, ct); !errors.Is(err, envelope.ErrKeyDisabled) {
		t.Fatalf("disabled version: got %v, want ErrKeyDisabled", err)
	}
}

func TestRotation(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	ct1 := seal(t, e, "orders-master", nil, "old")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}
	ct2 := seal(t, e, "orders-master", nil, "new")
	if v := headerVersion(t, ct2); v != 2 {
		t.Fatalf("post-rotation seal used version %d, want 2", v)
	}
	// Old ciphertexts still decrypt while the old version is enabled.
	if pt, err := e.Open(bg, nil, ct1); err != nil || string(pt) != "old" {
		t.Fatalf("old ciphertext: %q, %v", pt, err)
	}
	if pt, err := e.Open(bg, nil, ct2); err != nil || string(pt) != "new" {
		t.Fatalf("new ciphertext: %q, %v", pt, err)
	}
}

func TestRewrapPreservesBody(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()
	ec := map[string]string{"tenant": "t1"}
	ct1 := seal(t, e, "orders-master", ec, "data")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}

	rt := envelope.NewRotator(k, e)
	ct2, err := rt.Rewrap(bg, ct1)
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	if v := headerVersion(t, ct2); v != 2 {
		t.Fatalf("rewrapped version = %d, want 2", v)
	}
	// Nonce, ciphertext, and tag must be byte-identical.
	off1, off2 := nonceOffset(t, ct1), nonceOffset(t, ct2)
	if !bytes.Equal(ct1[off1:], ct2[off2:]) {
		t.Fatal("nonce/ciphertext/tag changed by rewrap")
	}
	if bytes.Equal(ct1[:off1], ct2[:off2]) {
		t.Fatal("header did not change on rewrap")
	}
	// Still opens with the same context.
	pt, err := e.Open(bg, ec, ct2)
	if err != nil || string(pt) != "data" {
		t.Fatalf("open rewrapped: %q, %v", pt, err)
	}
}

func TestRewrapDisabledFails(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()
	ct := seal(t, e, "orders-master", nil, "data")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}
	if err := k.DisableVersion("orders-master", 1); err != nil {
		t.Fatal(err)
	}
	rt := envelope.NewRotator(k, e)
	if _, err := rt.Rewrap(bg, ct); !errors.Is(err, envelope.ErrKeyDisabled) {
		t.Fatalf("rewrap disabled: got %v, want ErrKeyDisabled", err)
	}
}

func TestFullReencrypt(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()
	ec := map[string]string{"a": "b"}
	ct1 := seal(t, e, "orders-master", ec, "payload")
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}

	genBefore := k.Calls().Generate
	rt := envelope.NewRotator(k, e)
	ct2, err := rt.Reencrypt(bg, ec, ct1)
	if err != nil {
		t.Fatalf("Reencrypt: %v", err)
	}
	if got := k.Calls().Generate; got != genBefore+1 {
		t.Fatalf("full re-encrypt generated %d keys, want a fresh one", got-genBefore)
	}
	if v := headerVersion(t, ct2); v != 2 {
		t.Fatalf("re-encrypted version = %d, want 2", v)
	}
	off1, off2 := nonceOffset(t, ct1), nonceOffset(t, ct2)
	if bytes.Equal(ct1[off1:], ct2[off2:]) {
		t.Fatal("full re-encrypt must change nonce and ciphertext")
	}
	pt, err := e.Open(bg, ec, ct2)
	if err != nil || string(pt) != "payload" {
		t.Fatalf("open re-encrypted: %q, %v", pt, err)
	}
}

func TestKMSFailureLeavesNoResidue(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	boom := errors.New("boom")
	k.SetGenerateFault(boom)
	if _, err := e.Seal(bg, "orders-master", nil, []byte("x")); !errors.Is(err, boom) {
		t.Fatalf("Seal: got %v, want boom", err)
	}
	st := e.Cache().Stats()
	if st.GenerateCalls != 1 || st.Hits != 0 {
		t.Fatalf("stats after failure = %+v", st)
	}
	if live, _ := e.Cache().KeyUseStats(); len(live) != 0 {
		t.Fatalf("cache holds %d entries after failure", len(live))
	}

	// Next call regenerates from scratch.
	k.SetGenerateFault(nil)
	seal(t, e, "orders-master", nil, "x")
	if got := k.Calls().Generate; got != 2 {
		t.Fatalf("generate calls = %d, want 2", got)
	}
}

func TestConcurrentFailureBroadcast(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	boom := errors.New("generate failed")
	k.SetGenerateFault(boom)
	bar := kmsstub.NewBarrier()
	k.SetGenerateBarrier(bar)

	const n = 4
	start := make(chan struct{})
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			<-start
			_, err := e.Seal(bg, "orders-master", nil, []byte("x"))
			errs <- err
		}()
	}
	close(start)
	<-bar.Entered()
	// Wait until every goroutine has taken a cache miss. The generator
	// is blocked inside the KMS and holds the only in-flight slot, so
	// the other three are necessarily waiting on it.
	deadline := time.Now().Add(5 * time.Second)
	for e.Cache().Stats().Misses < n {
		if time.Now().After(deadline) {
			t.Fatal("waiters did not arrive at the cache")
		}
		time.Sleep(time.Millisecond)
	}
	bar.Release()
	for i := 0; i < n; i++ {
		if err := <-errs; !errors.Is(err, boom) {
			t.Fatalf("waiter %d: got %v, want boom", i, err)
		}
	}
	if got := k.Calls().Generate; got != 1 {
		t.Fatalf("generate calls = %d, want 1 (singleflight)", got)
	}
	if live, _ := e.Cache().KeyUseStats(); len(live) != 0 {
		t.Fatal("cache holds an entry after failure")
	}

	k.SetGenerateFault(nil)
	k.SetGenerateBarrier(nil)
	seal(t, e, "orders-master", nil, "x")
}

func TestBarrierCancellation(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	bar := kmsstub.NewBarrier()
	k.SetGenerateBarrier(bar)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan error, 1)
	go func() {
		_, err := e.Seal(ctx, "orders-master", nil, []byte("x"))
		done <- err
	}()
	<-bar.Entered()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled seal: got %v, want context.Canceled", err)
	}
	if live, _ := e.Cache().KeyUseStats(); len(live) != 0 {
		t.Fatal("cache holds an entry after cancellation")
	}
	k.SetGenerateBarrier(nil)
	seal(t, e, "orders-master", nil, "x")
}

func TestCloseDuringBlockedGenerate(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	bar := kmsstub.NewBarrier()
	k.SetGenerateBarrier(bar)

	done := make(chan error, 1)
	go func() {
		_, err := e.Seal(bg, "orders-master", nil, []byte("x"))
		done <- err
	}()
	<-bar.Entered()
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	bar.Release()
	if err := <-done; !errors.Is(err, envelope.ErrClosed) {
		t.Fatalf("seal racing close: got %v, want ErrClosed", err)
	}
}

func TestCloseDuringEncryptNeverYieldsZeroKeyCiphertext(t *testing.T) {
	for attempt := 0; attempt < 30; attempt++ {
		k := newKMS(t, "orders-master")
		e := envelope.New(k)
		seal(t, e, "orders-master", nil, "warm") // pre-warm the cache

		const n = 20
		results := make(chan error, n)
		go func() {
			for i := 0; i < n; i++ {
				ct, err := e.Seal(bg, "orders-master", nil, []byte("x"))
				switch {
				case err == nil:
					// A ciphertext produced under a zeroed key would
					// fail to open on a fresh instance.
					fresh := envelope.New(k)
					_, oerr := fresh.Open(bg, nil, ct)
					fresh.Close()
					if oerr != nil {
						err = fmt.Errorf("undecryptable ciphertext (zeroed key?): %w", oerr)
					}
				case errors.Is(err, envelope.ErrClosed):
					err = nil
				default:
					err = fmt.Errorf("unexpected seal error: %w", err)
				}
				results <- err
			}
		}()
		e.Close()
		for i := 0; i < n; i++ {
			if err := <-results; err != nil {
				t.Fatalf("attempt %d: %v", attempt, err)
			}
		}
	}
}
