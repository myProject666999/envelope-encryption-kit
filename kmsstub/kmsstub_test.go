package kmsstub_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	envelope "envelope-encryption-kit"
	"envelope-encryption-kit/kmsstub"
)

var bg = context.Background()

func TestGenerateUnwrapRoundtrip(t *testing.T) {
	k := kmsstub.New()
	if err := k.AddKey("orders-master"); err != nil {
		t.Fatal(err)
	}
	dk, err := k.GenerateDataKey(bg, "orders-master")
	if err != nil {
		t.Fatal(err)
	}
	if len(dk.Plaintext) != 32 {
		t.Fatalf("data key is %d bytes, want 32", len(dk.Plaintext))
	}
	if len(dk.Wrapped) != 60 {
		t.Fatalf("wrapped key is %d bytes, want 60 (12 nonce + 32 + 16 tag)", len(dk.Wrapped))
	}
	if dk.Version != 1 {
		t.Fatalf("version = %d, want 1", dk.Version)
	}
	pt, err := k.UnwrapDataKey(bg, "orders-master", 1, dk.Wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, dk.Plaintext) {
		t.Fatal("unwrap did not round-trip")
	}
	if got := k.Calls(); got.Generate != 1 || got.Unwrap != 1 {
		t.Fatalf("calls = %+v", got)
	}
}

func TestRotateDisableRewrap(t *testing.T) {
	k := kmsstub.New()
	if err := k.AddKey("orders-master"); err != nil {
		t.Fatal(err)
	}
	dk, err := k.GenerateDataKey(bg, "orders-master")
	if err != nil {
		t.Fatal(err)
	}
	v, err := k.Rotate("orders-master")
	if err != nil || v != 2 {
		t.Fatalf("Rotate = %d, %v", v, err)
	}
	if cur, _ := k.CurrentVersion("orders-master"); cur != 2 {
		t.Fatalf("current version = %d, want 2", cur)
	}

	// Rewrap moves the wrapped key to version 2.
	rw, nv, err := k.RewrapDataKey(bg, "orders-master", 1, dk.Wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if nv != 2 {
		t.Fatalf("rewrapped to version %d, want 2", nv)
	}
	pt, err := k.UnwrapDataKey(bg, "orders-master", 2, rw)
	if err != nil || !bytes.Equal(pt, dk.Plaintext) {
		t.Fatalf("unwrapped rewrap: %v", err)
	}

	// Disabling version 1 breaks unwrap and rewrap with it.
	if err := k.DisableVersion("orders-master", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := k.UnwrapDataKey(bg, "orders-master", 1, dk.Wrapped); !errors.Is(err, envelope.ErrKeyDisabled) {
		t.Fatalf("unwrap disabled: got %v, want ErrKeyDisabled", err)
	}
	if _, _, err := k.RewrapDataKey(bg, "orders-master", 1, dk.Wrapped); !errors.Is(err, envelope.ErrKeyDisabled) {
		t.Fatalf("rewrap disabled: got %v, want ErrKeyDisabled", err)
	}

	// ScheduleDeletion records intent without disabling.
	if err := k.ScheduleDeletion("orders-master", 2); err != nil {
		t.Fatal(err)
	}
	if !k.PendingDeletion("orders-master", 2) {
		t.Fatal("version 2 not marked pending deletion")
	}
}

func TestFaultInjectionAndBarrier(t *testing.T) {
	k := kmsstub.New()
	if err := k.AddKey("orders-master"); err != nil {
		t.Fatal(err)
	}
	boom := errors.New("boom")
	k.SetGenerateFault(boom)
	if _, err := k.GenerateDataKey(bg, "orders-master"); !errors.Is(err, boom) {
		t.Fatalf("got %v, want boom", err)
	}
	k.SetGenerateFault(nil)

	bar := kmsstub.NewBarrier()
	k.SetUnwrapBarrier(bar)
	done := make(chan error, 1)
	go func() {
		_, err := k.UnwrapDataKey(bg, "orders-master", 1, make([]byte, 60))
		done <- err
	}()
	<-bar.Entered()
	bar.Release()
	if err := <-done; err == nil {
		t.Fatal("unwrap of garbage should fail after release")
	}
}
