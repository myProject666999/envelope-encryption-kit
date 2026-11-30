package envelope

import (
	"context"
	"errors"
	"fmt"
)

// Rotator re-wraps ciphertexts to the current master-key version and
// runs resumable batch re-encryption over a RecordStore.
type Rotator struct {
	kms KeyService
	env *Envelope
}

// NewRotator creates a Rotator. env is used for full re-encryption; it
// may be nil if only Rewrap is called.
func NewRotator(kms KeyService, env *Envelope) *Rotator {
	return &Rotator{kms: kms, env: env}
}

// Rewrap unwraps the ciphertext's data key and re-wraps it with the
// current master-key version. The header changes; the nonce, ciphertext,
// and tag bytes are preserved exactly, so the result still opens with
// the same encryption context. The data itself is not re-encrypted: see
// Reencrypt and the package documentation for when that is required.
func (r *Rotator) Rewrap(ctx context.Context, data []byte) ([]byte, error) {
	p, err := parse(data)
	if err != nil {
		return nil, err
	}
	wrapped, version, err := r.kms.RewrapDataKey(ctx, p.keyID, p.version, p.wrapped)
	if err != nil {
		if errors.Is(err, ErrKeyDisabled) {
			return nil, err
		}
		return nil, fmt.Errorf("envelope: rewrap key %q version %d: %w", p.keyID, p.version, err)
	}
	out := marshal(p.keyID, version, wrapped, p.nonce, p.ciphertext)
	if r.env != nil {
		r.env.logDebug("envelope: rewrapped",
			"key_id", p.keyID,
			"old_version", p.version,
			"new_version", version)
	}
	return out, nil
}

// Reencrypt fully re-encrypts a ciphertext: it opens it, generates a
// fresh data key and nonce, and seals again. Use it — not Rewrap — when
// the data key itself may have been compromised.
func (r *Rotator) Reencrypt(ctx context.Context, encCtx map[string]string, data []byte) ([]byte, error) {
	p, err := parse(data)
	if err != nil {
		return nil, err
	}
	pt, err := r.env.Open(ctx, encCtx, data)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(pt)
	return r.env.sealFresh(ctx, p.keyID, encCtx, pt)
}

// Record is one stored ciphertext plus the revision used for
// compare-and-swap writes.
type Record struct {
	ID         string
	Ciphertext []byte
	Revision   int64
}

// RecordStore is the storage interface batch re-encryption runs against.
type RecordStore interface {
	// Scan returns all records in a stable order.
	Scan(ctx context.Context) ([]Record, error)
	// CompareAndSwap replaces the record's ciphertext only if its
	// revision still equals expectRevision; otherwise it returns
	// ErrRecordConflict and leaves the other writer's data untouched.
	CompareAndSwap(ctx context.Context, id string, expectRevision int64, ciphertext []byte) error
}

// BatchStats summarizes one batch re-encryption run.
type BatchStats struct {
	Scanned   int // records read
	Rewrapped int // records re-wrapped (or fully re-encrypted) and written back
	Skipped   int // records already at the current key version
	Conflicts int // records lost to a concurrent writer (left untouched)
	Failures  int // records that failed, e.g. disabled key versions
}

// BatchOptions tunes ReencryptBatch.
type BatchOptions struct {
	// FullReencrypt fully re-encrypts each record (new data key and
	// nonce) instead of only re-wrapping. Use it when data keys may have
	// been compromised.
	FullReencrypt bool
	// ContextFor supplies the encryption context of a record; required
	// for FullReencrypt, ignored otherwise. Nil means an empty context
	// for every record.
	ContextFor func(recordID string) map[string]string
}

// ReencryptBatch scans the store in order and brings every record to the
// current master-key version. Records already current are skipped;
// records changed by another writer lose the race and are counted as
// conflicts, never overwritten; records that fail (for example because
// their key version is disabled) are counted as failures and do not
// abort the run.
//
// Runs are resumable: a record already processed reads as current on the
// next scan and is skipped, so re-running after an interruption
// processes only what remains and converges to the same final state as
// one uninterrupted run.
func (r *Rotator) ReencryptBatch(ctx context.Context, store RecordStore, opts *BatchOptions) (BatchStats, error) {
	var o BatchOptions
	if opts != nil {
		o = *opts
	}
	recs, err := store.Scan(ctx)
	if err != nil {
		return BatchStats{}, fmt.Errorf("envelope: batch scan: %w", err)
	}
	var st BatchStats
	for _, rec := range recs {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		st.Scanned++
		p, err := parse(rec.Ciphertext)
		if err != nil {
			st.Failures++
			continue
		}
		cur, err := r.kms.CurrentVersion(p.keyID)
		if err != nil {
			st.Failures++
			continue
		}
		if p.version == cur {
			st.Skipped++
			continue
		}
		var out []byte
		if o.FullReencrypt {
			var ec map[string]string
			if o.ContextFor != nil {
				ec = o.ContextFor(rec.ID)
			}
			out, err = r.Reencrypt(ctx, ec, rec.Ciphertext)
		} else {
			out, err = r.Rewrap(ctx, rec.Ciphertext)
		}
		if err != nil {
			st.Failures++
			continue
		}
		if err := store.CompareAndSwap(ctx, rec.ID, rec.Revision, out); err != nil {
			if errors.Is(err, ErrRecordConflict) {
				st.Conflicts++
			} else {
				st.Failures++
			}
			continue
		}
		st.Rewrapped++
	}
	return st, nil
}
