//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/rand"
)

type independentCommissionedRetentionTrust struct{ client *retentionIndependentClient }

func newIndependentCommissionedRetentionTrust(c *retentionIndependentClient) *independentCommissionedRetentionTrust {
	return &independentCommissionedRetentionTrust{client: c}
}
func (p *retentionIndependentClient) snapshot() retentionIndependentReply {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.head
}
func (t *independentCommissionedRetentionTrust) configuration() retentionAnchorConfig {
	if t == nil || t.client == nil {
		return retentionAnchorConfig{}
	}
	return t.client.cfg
}
func retentionHeadFromIndependent(r retentionIndependentReply) retentionAnchorHead {
	return retentionAnchorHead{Record: r.Record, Body: r.Record.Body, Pin: r.Anchor}
}
func (t *independentCommissionedRetentionTrust) current(ctx context.Context, f SignedGenerationFloor, pin [32]byte) (retentionAnchorHead, error) {
	var zero retentionAnchorHead
	cfg := t.configuration()
	if !retentionSourceVerified(cfg, f) {
		return zero, ErrBindingMismatch
	}
	ch := retentionClockChallenge{Scope: cfg.Scope, PriorPin: pin, SourceRevision: f.Generation, SourceCheckpoint: f.Checkpoint}
	if _, e := rand.Read(ch.Nonce[:]); e != nil {
		return zero, e
	}
	r, e := t.client.call(ctx, "readback", f, pin, ch)
	if e != nil {
		return zero, e
	}
	if _, e = verifyRetentionFreshReadback(cfg, f, pin, ch, r.Readback); e != nil {
		return zero, e
	}
	return retentionHeadFromIndependent(r), nil
}
func (t *independentCommissionedRetentionTrust) advance(ctx context.Context, pin [32]byte, f SignedGenerationFloor) (retentionAnchorHead, error) {
	var zero retentionAnchorHead
	if !retentionSourceVerified(t.configuration(), f) {
		return zero, ErrBindingMismatch
	}
	r, e := t.client.call(ctx, "advance", f, pin, retentionClockChallenge{})
	if e != nil {
		return zero, e
	}
	return retentionHeadFromIndependent(r), nil
}
func (t *independentCommissionedRetentionTrust) readback(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
	var zero retentionFreshReadback
	cfg := t.configuration()
	if !validRetentionConfig(cfg) {
		return zero, ErrInvalidAuthority
	}
	// Use only the source signature embedded in the last verified role record.
	// This avoids acquiring the source store lock from a readback callback.
	last := t.client.snapshot()
	b := last.Record.Body
	if last.Anchor != ch.PriorPin || b.SourceRevision != ch.SourceRevision || b.SourceCheckpoint != ch.SourceCheckpoint {
		return zero, ErrBindingMismatch
	}
	f := SignedGenerationFloor{SourceOperator: cfg.SourceOperator, Profile: cfg.Profile, Generation: b.SourceRevision, Checkpoint: b.SourceCheckpoint, SignedEvidence: b.SourceSignature[:]}
	r, e := t.client.call(ctx, "readback", f, ch.PriorPin, ch)
	if e != nil {
		return zero, e
	}
	if _, e = verifyRetentionFreshReadback(cfg, f, ch.PriorPin, ch, r.Readback); e != nil {
		return zero, e
	}
	return r.Readback, nil
}
