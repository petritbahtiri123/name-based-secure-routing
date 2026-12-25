//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import "context"

// The source has only this control-plane capability; no clock head, clock
// signing key, or anchor role state is needed by a remote implementation.
type commissionedRetentionTrust interface {
	configuration() retentionAnchorConfig
	current(context.Context, SignedGenerationFloor, [32]byte) (retentionAnchorHead, error)
	advance(context.Context, [32]byte, SignedGenerationFloor) (retentionAnchorHead, error)
	readback(context.Context, retentionClockChallenge) (retentionFreshReadback, error)
}
type localCommissionedRetentionTrust struct {
	anchor *retentionAnchor
	clock  retentionClockProvider
}

func (t localCommissionedRetentionTrust) configuration() retentionAnchorConfig {
	return t.anchor.config
}
func (t localCommissionedRetentionTrust) current(_ context.Context, _ SignedGenerationFloor, pin [32]byte) (retentionAnchorHead, error) {
	return t.anchor.read(pin)
}
func (t localCommissionedRetentionTrust) advance(ctx context.Context, pin [32]byte, f SignedGenerationFloor) (retentionAnchorHead, error) {
	return t.anchor.advance(ctx, pin, f, t.clock)
}
func (t localCommissionedRetentionTrust) readback(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
	return t.anchor.freshReadback(ctx, ch, t.clock)
}
