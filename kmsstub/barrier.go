package kmsstub

import (
	"context"
	"sync"
)

// Barrier blocks KMS calls until released, letting tests pause an
// operation inside the key service. A Barrier is one-shot: once
// released, every current and future Wait returns immediately.
type Barrier struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// NewBarrier creates an unreleased Barrier.
func NewBarrier() *Barrier {
	return &Barrier{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
}

// Wait signals arrival on Entered and blocks until Release is called or
// ctx is done.
func (b *Barrier) Wait(ctx context.Context) error {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Entered is signalled (buffered, once) when the first call arrives.
func (b *Barrier) Entered() <-chan struct{} { return b.entered }

// Release unblocks all current and future Wait calls.
func (b *Barrier) Release() {
	b.once.Do(func() { close(b.release) })
}
