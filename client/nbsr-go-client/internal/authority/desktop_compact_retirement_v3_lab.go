//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Source signer derives disposition from the actual independently anchored
// current durable row, never a caller-supplied "retired" assertion. The
// current source and gateway pins are retained separately by the source role.
// Fresh clock readback is obtained before entering the source storage lock.
func (s *desktopMultiPolicyStore) signCompactV3Retirement(ctx context.Context, x wirepeer.RoadmapCompactV3RetirementContext, raw []byte, expectedGate, expectedSource [32]byte) (wirepeer.RoadmapCompactV3RetirementProof, error) {
	var zero wirepeer.RoadmapCompactV3RetirementProof
	p := x.Gateway.Profile
	if ctx == nil || ctx.Err() != nil || expectedGate == ([32]byte{}) || expectedSource == ([32]byte{}) ||
		x.Gateway.Expected != expectedGate || x.Source.Pin != expectedSource || p.Scope != s.scope || p.Source != s.pin ||
		p.SourceOperator != s.floor.sourceOperator || p.SourceProfile != s.floor.profile {
		return zero, ErrBindingMismatch
	}
	b, e := wirepeer.RoadmapCompactV3RetirementExpected(x, raw)
	if e != nil {
		return zero, e
	}
	var result wirepeer.RoadmapCompactV3RetirementProof
	e = s.withStateLock(ctx, func() error {
		f, e := s.floor.Load(ctx, s.floor.sourceOperator, s.floor.profile)
		if e != nil || uint64(f.Generation) != b.SourceRevision || [32]byte(f.Checkpoint) != b.SourceCheckpoint || !bytes.Equal(f.SignedEvidence, x.Source.Floor.SignedEvidence) {
			return ErrFloorInvalid
		}
		st, e := s.readMulti(f)
		if e != nil || st.ClockInvalid || st.ObservedAt > b.Clock.Upper {
			return ErrFloorInvalid
		}
		for _, row := range st.Rows {
			if row.Device.ID != b.Owner {
				continue
			}
			if row.Phase != desktopPolicyIssued || row.RevokeIntent || row.Prepared != nil || row.PreviousDigest == nil || row.GrantDigest != b.Current || *row.PreviousDigest != b.CurrentPrior ||
				row.effectiveLeaseGeneration() != b.CurrentGeneration || row.IssuedUntil != b.CurrentDeadline || uint64(row.Revision) != b.SourceRowRevision ||
				b.Clock.Upper >= row.EntitlementUntil || b.Clock.Upper >= row.Device.CredentialExpiresAt || row.hasGrantDigest(b.Prior) || row.hasGrantDigest(b.Successor) {
				return ErrBindingMismatch
			}
			msg, e := wirepeer.RoadmapCompactV3RetirementSigningBytes(b)
			if e != nil {
				return e
			}
			sig, e := s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
			if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(s.pin[:], msg, sig) {
				return ErrFloorInvalid
			}
			result = wirepeer.RoadmapCompactV3RetirementProof{Body: b, Signature: [64]byte(sig)}
			return nil
		}
		return ErrUnknownIdentity
	})
	if e != nil || ctx.Err() != nil {
		return zero, ErrFloorInvalid
	}
	return result, nil
}
