package envelope_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	envelope "envelope-encryption-kit"
)

type memRec struct {
	ct  []byte
	rev int64
}

// memStore is an in-memory RecordStore. beforeCAS runs inside
// CompareAndSwap before the revision check, letting tests play a
// concurrent writer.
type memStore struct {
	mu        sync.Mutex
	order     []string
	recs      map[string]memRec
	beforeCAS func(id string)
}

func newMemStore() *memStore {
	return &memStore{recs: make(map[string]memRec)}
}

func (s *memStore) put(id string, ct []byte) {
	s.order = append(s.order, id)
	s.recs[id] = memRec{ct: ct, rev: 1}
}

func (s *memStore) Scan(ctx context.Context) ([]envelope.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]envelope.Record, 0, len(s.order))
	for _, id := range s.order {
		r := s.recs[id]
		out = append(out, envelope.Record{ID: id, Ciphertext: r.ct, Revision: r.rev})
	}
	return out, nil
}

func (s *memStore) CompareAndSwap(ctx context.Context, id string, rev int64, ct []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.beforeCAS != nil {
		s.beforeCAS(id)
	}
	r := s.recs[id]
	if r.rev != rev {
		return envelope.ErrRecordConflict
	}
	s.recs[id] = memRec{ct: ct, rev: rev + 1}
	return nil
}

func (s *memStore) get(id string) memRec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recs[id]
}

func TestBatchReencrypt(t *testing.T) {
	k := newKMS(t, "orders-master", "legacy-master")
	e := envelope.New(k)
	defer e.Close()

	disabledCt := seal(t, e, "legacy-master", nil, "disabled")
	normals := make([][]byte, 4)
	for i := range normals {
		normals[i] = seal(t, e, "orders-master", nil, fmt.Sprintf("normal-%d", i))
	}
	conflictCt := seal(t, e, "orders-master", nil, "conflict")

	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Rotate("legacy-master"); err != nil {
		t.Fatal(err)
	}
	if err := k.DisableVersion("legacy-master", 1); err != nil {
		t.Fatal(err)
	}

	currents := make([][]byte, 4)
	for i := range currents {
		currents[i] = seal(t, e, "orders-master", nil, fmt.Sprintf("current-%d", i))
	}
	otherCt := seal(t, e, "orders-master", nil, "other-writer")

	store := newMemStore()
	for i, ct := range normals {
		store.put(fmt.Sprintf("rec-normal-%d", i), ct)
	}
	store.put("rec-conflict", conflictCt)
	store.put("rec-disabled", disabledCt)
	for i, ct := range currents {
		store.put(fmt.Sprintf("rec-current-%d", i), ct)
	}

	conflicted := false
	store.beforeCAS = func(id string) {
		if id == "rec-conflict" && !conflicted {
			conflicted = true
			r := store.recs[id]
			store.recs[id] = memRec{ct: otherCt, rev: r.rev + 1}
		}
	}

	rt := envelope.NewRotator(k, e)
	st, err := rt.ReencryptBatch(bg, store, nil)
	if err != nil {
		t.Fatalf("ReencryptBatch: %v", err)
	}
	want := envelope.BatchStats{Scanned: 10, Rewrapped: 4, Skipped: 4, Conflicts: 1, Failures: 1}
	if st != want {
		t.Fatalf("first run = %+v, want %+v", st, want)
	}

	// Rewrapped records open with their original plaintext at version 2.
	for i := range normals {
		id := fmt.Sprintf("rec-normal-%d", i)
		rec := store.get(id)
		if v := headerVersion(t, rec.ct); v != 2 {
			t.Fatalf("%s version = %d, want 2", id, v)
		}
		pt, err := e.Open(bg, nil, rec.ct)
		if err != nil || string(pt) != fmt.Sprintf("normal-%d", i) {
			t.Fatalf("%s opens to %q, %v", id, pt, err)
		}
	}
	// The conflicting record kept the other writer's data.
	if rec := store.get("rec-conflict"); string(mustOpen(t, e, rec.ct)) != "other-writer" {
		t.Fatal("conflicting record was overwritten")
	}

	// Second run: everything is done except the disabled record, which
	// fails again.
	st2, err := rt.ReencryptBatch(bg, store, nil)
	if err != nil {
		t.Fatalf("second ReencryptBatch: %v", err)
	}
	want2 := envelope.BatchStats{Scanned: 10, Skipped: 9, Failures: 1}
	if st2 != want2 {
		t.Fatalf("second run = %+v, want %+v", st2, want2)
	}
}

func mustOpen(t *testing.T, e *envelope.Envelope, ct []byte) []byte {
	t.Helper()
	pt, err := e.Open(bg, nil, ct)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return pt
}

func TestBatchResume(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	const n = 10
	msgs := make([]string, n)
	store := newMemStore()
	for i := 0; i < n; i++ {
		msgs[i] = fmt.Sprintf("msg-%d", i)
		store.put(fmt.Sprintf("rec-%d", i), seal(t, e, "orders-master", nil, msgs[i]))
	}
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}

	// Crash after 4 successful writes.
	ctx, cancel := context.WithCancel(bg)
	count := 0
	store.beforeCAS = func(id string) {
		count++
		if count == 4 {
			cancel()
		}
	}
	rt := envelope.NewRotator(k, e)
	st1, err := rt.ReencryptBatch(ctx, store, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted run: got %v, want context.Canceled", err)
	}
	if st1.Rewrapped != 4 {
		t.Fatalf("interrupted run rewrapped %d, want 4", st1.Rewrapped)
	}

	// Resume: only the remaining records are processed.
	store.beforeCAS = nil
	st2, err := rt.ReencryptBatch(bg, store, nil)
	if err != nil {
		t.Fatalf("resumed run: %v", err)
	}
	want2 := envelope.BatchStats{Scanned: n, Rewrapped: n - 4, Skipped: 4}
	if st2 != want2 {
		t.Fatalf("resumed run = %+v, want %+v", st2, want2)
	}

	// Final state equals an uninterrupted run: every record at version
	// 2, decrypting to its original message.
	for i := 0; i < n; i++ {
		rec := store.get(fmt.Sprintf("rec-%d", i))
		if v := headerVersion(t, rec.ct); v != 2 {
			t.Fatalf("rec-%d version = %d, want 2", i, v)
		}
		if pt := mustOpen(t, e, rec.ct); string(pt) != msgs[i] {
			t.Fatalf("rec-%d opens to %q, want %q", i, pt, msgs[i])
		}
	}
}

func TestBatchFullReencrypt(t *testing.T) {
	k := newKMS(t, "orders-master")
	e := envelope.New(k)
	defer e.Close()

	ec := map[string]string{"tenant": "t1"}
	store := newMemStore()
	store.put("rec-0", seal(t, e, "orders-master", ec, "secret"))
	if _, err := k.Rotate("orders-master"); err != nil {
		t.Fatal(err)
	}

	rt := envelope.NewRotator(k, e)
	st, err := rt.ReencryptBatch(bg, store, &envelope.BatchOptions{
		FullReencrypt: true,
		ContextFor:    func(id string) map[string]string { return ec },
	})
	if err != nil {
		t.Fatalf("ReencryptBatch: %v", err)
	}
	if st.Rewrapped != 1 {
		t.Fatalf("stats = %+v, want 1 rewrapped", st)
	}
	rec := store.get("rec-0")
	if v := headerVersion(t, rec.ct); v != 2 {
		t.Fatalf("version = %d, want 2", v)
	}
	if pt, err := e.Open(bg, ec, rec.ct); err != nil || string(pt) != "secret" {
		t.Fatalf("opens to %q, %v", pt, err)
	}
}
