//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Local-only readback evidence. It is not a grant, a certified UTC reading,
// pruning permission or a transport frame.
type retentionFreshReadback struct {
	Record    retentionAnchorRecord
	Clock     retentionClockSample
	Signature [64]byte
}
type retentionVerifiedReadback struct {
	SourceRevision         AuthorityGeneration
	SourceCheckpoint       CheckpointDigest
	AnchorPin              [32]byte
	ClockLower, ClockUpper uint64
}
type retentionReadbackProvider func(context.Context, retentionClockChallenge) (retentionFreshReadback, error)

func retentionReadbackSigningBytes(pin [32]byte, sample retentionClockSample) []byte {
	raw, _ := json.Marshal(struct {
		Pin   [32]byte
		Clock retentionClockSample
	}{pin, sample})
	return append([]byte("NBSR retention lab fresh head readback v1\x00"), raw...)
}
func retentionReadbackClockOK(c retentionAnchorConfig, old retentionAnchorBody, now retentionClockSample, ch retentionClockChallenge) bool {
	return retentionClockVerified(c, now, ch) && ch.SourceRevision == old.SourceRevision && ch.SourceCheckpoint == old.SourceCheckpoint &&
		now.Sequence > old.Clock.Sequence && now.Lower >= old.Clock.Lower && now.Upper >= old.Clock.Upper
}

// This function uses only public keys and independently supplied expected pins.
// The challenge is chosen by the verifier, not the party proving freshness.
func verifyRetentionFreshReadback(c retentionAnchorConfig, source SignedGenerationFloor, expected [32]byte, ch retentionClockChallenge, r retentionFreshReadback) (retentionVerifiedReadback, error) {
	var zero retentionVerifiedReadback
	if !validRetentionConfig(c) || !retentionSourceVerified(c, source) || expected == ([32]byte{}) || ch.PriorPin != expected ||
		ch.SourceRevision != source.Generation || ch.SourceCheckpoint != source.Checkpoint || !retentionRecordValid(c, r.Record) {
		return zero, ErrBindingMismatch
	}
	raw, e := json.Marshal(r.Record)
	if e != nil || len(raw) > retentionAnchorMaxBytes || sha256.Sum256(raw) != expected {
		return zero, ErrFloorInvalid
	}
	b := r.Record.Body
	if b.SourceRevision != source.Generation || b.SourceCheckpoint != source.Checkpoint ||
		!retentionReadbackClockOK(c, b, r.Clock, ch) || !ed25519.Verify(c.AnchorPin[:], retentionReadbackSigningBytes(expected, r.Clock), r.Signature[:]) {
		return zero, ErrFloorInvalid
	}
	return retentionVerifiedReadback{SourceRevision: b.SourceRevision, SourceCheckpoint: b.SourceCheckpoint, AnchorPin: expected, ClockLower: r.Clock.Lower, ClockUpper: r.Clock.Upper}, nil
}

// Run outside gateway mutation locks; the provider must honor cancellation.
// The upper bound is the clock role's asserted interval at sampling, not an
// extrapolated bound at future application time. No use as an admission clock.
func queryRetentionReadback(ctx context.Context, c retentionAnchorConfig, source SignedGenerationFloor, expected [32]byte, provider retentionReadbackProvider) (retentionVerifiedReadback, error) {
	var zero retentionVerifiedReadback
	if ctx == nil || provider == nil || !validRetentionConfig(c) || expected == ([32]byte{}) || !retentionSourceVerified(c, source) {
		return zero, ErrBindingMismatch
	}
	ch := retentionClockChallenge{Scope: c.Scope, PriorPin: expected, SourceRevision: source.Generation, SourceCheckpoint: source.Checkpoint}
	if _, e := rand.Read(ch.Nonce[:]); e != nil {
		return zero, e
	}
	bounded, cancel := context.WithTimeout(ctx, retentionClockBudget)
	defer cancel()
	start := time.Now()
	r, e := provider(bounded, ch)
	if e != nil {
		return zero, e
	}
	if bounded.Err() != nil || time.Since(start) >= retentionClockBudget {
		return zero, ErrFloorInvalid
	}
	result, e := verifyRetentionFreshReadback(c, source, expected, ch, r)
	if e != nil || bounded.Err() != nil || time.Since(start) >= retentionClockBudget {
		return zero, ErrFloorInvalid
	}
	return result, nil
}

// The anchor role reopens the exact independently pinned durable record
// *after* obtaining the fresh independent clock sample. It signs only the
// readback, never an ACP authorization. No clock provider I/O under file lock.
func (a *retentionAnchor) freshReadback(ctx context.Context, ch retentionClockChallenge, clock retentionClockProvider) (retentionFreshReadback, error) {
	var zero retentionFreshReadback
	if ctx == nil || clock == nil || ch.Scope != a.config.Scope || ch.PriorPin == ([32]byte{}) || ch.Nonce == ([32]byte{}) {
		return zero, ErrBindingMismatch
	}
	bounded, cancel := context.WithTimeout(ctx, retentionClockBudget)
	defer cancel()
	start := time.Now()
	sample, e := clock(bounded, ch)
	if e != nil {
		return zero, e
	}
	if bounded.Err() != nil || time.Since(start) >= retentionClockBudget || !retentionClockVerified(a.config, sample, ch) {
		return zero, ErrFloorInvalid
	}
	var result retentionFreshReadback
	e = a.locked(bounded, func() error {
		head, e := a.read(ch.PriorPin)
		if e != nil {
			return e
		}
		if !retentionReadbackClockOK(a.config, head.Body, sample, ch) {
			return ErrFloorInvalid
		}
		raw := retentionReadbackSigningBytes(head.Pin, sample)
		sig, e := a.signer.Sign(rand.Reader, raw, crypto.Hash(0))
		if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(a.config.AnchorPin[:], raw, sig) || bounded.Err() != nil || time.Since(start) >= retentionClockBudget {
			return ErrFloorInvalid
		}
		result = retentionFreshReadback{Record: head.Record, Clock: sample, Signature: [64]byte(sig)}
		return nil
	})
	if e != nil || bounded.Err() != nil || time.Since(start) >= retentionClockBudget {
		return zero, ErrFloorInvalid
	}
	return result, nil
}
