//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"path/filepath"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// p and the anchor pin come from the commissioned control-plane config, not
// a client request. Read the independently pinned anchor outside source file
// locks, then re-open the exact signed source head under both durable locks.
func (s *desktopMultiPolicyStore) withCommissionedSource(ctx context.Context, p wirepeer.RoadmapAuthorityV3Profile, route AcquireRequest, expectedAnchor [32]byte, provider retentionReadbackProvider, clock func() uint64, use func(desktopMultiPolicySnapshot, wirepeer.RoadmapACPRetentionFloorV2, uint64) error) error {
	if s == nil || s.desktopPolicyStore == nil || ctx == nil || ctx.Err() != nil || clock == nil || use == nil || p.Version != wirepeer.RoadmapAuthorityV3CommissionedProfileName || p.Scope != s.scope || p.Source != s.pin || p.SourceOperator != s.floor.sourceOperator || p.SourceProfile != s.floor.profile || p.Service != route.Intent.ServiceIdentity || p.Policy != [32]byte(route.Key.PolicyHash) {
		return ErrBindingMismatch
	}
	other, e := newDesktopMultiPolicyStore(filepath.Dir(s.statePath), filepath.Dir(s.floor.path), route, s.pin, s.signer)
	if e != nil || other.scope != s.scope {
		return ErrBindingMismatch
	}
	cfg := retentionAnchorConfig{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source, AnchorPin: p.Anchor, ClockPin: p.Clock}
	head, e := s.floor.Load(ctx, s.floor.sourceOperator, s.floor.profile)
	if e != nil {
		return e
	}
	fresh, e := queryRetentionReadback(ctx, cfg, head, expectedAnchor, provider)
	if e != nil {
		return e
	}
	return s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(_ string, f SignedGenerationFloor) error {
			if ctx.Err() != nil || f.SourceOperator != head.SourceOperator || f.Profile != head.Profile || f.Generation != head.Generation || f.Checkpoint != head.Checkpoint || !bytes.Equal(f.SignedEvidence, head.SignedEvidence) || fresh.SourceRevision != f.Generation || fresh.SourceCheckpoint != f.Checkpoint || fresh.AnchorPin != expectedAnchor {
				return ErrFloorInvalid
			}
			state, e := s.readMulti(f)
			if e != nil {
				return e
			}
			at := clock()
			if state.ClockInvalid || at < state.ObservedAt || at < fresh.ClockLower || at > fresh.ClockUpper || !validUnixTime(at) {
				return ErrFloorInvalid
			}
			floor := wirepeer.RoadmapACPRetentionFloorV2{SourceOperator: f.SourceOperator, Profile: f.Profile, Generation: uint64(f.Generation), Checkpoint: [32]byte(f.Checkpoint), SignedEvidence: bytes.Clone(f.SignedEvidence)}
			return use(state, floor, at)
		})
	})
}

// Enrollment alone never authorizes. A roster proof must attest all and only
// the existing authenticated, nonexpired enrolled source identities.
func (s *desktopMultiPolicyStore) signCommissionedRoster(ctx context.Context, p wirepeer.RoadmapAuthorityV3Profile, route AcquireRequest, anchorPin [32]byte, provider retentionReadbackProvider, clock func() uint64) (proof wirepeer.RoadmapAuthorityV3Commission, floor wirepeer.RoadmapACPRetentionFloorV2, result error) {
	result = s.withCommissionedSource(ctx, p, route, anchorPin, provider, clock, func(state desktopMultiPolicySnapshot, f wirepeer.RoadmapACPRetentionFloorV2, at uint64) error {
		if p.OwnerCount == 0 || p.OwnerCount > 32 || len(state.Rows) != int(p.OwnerCount) {
			return ErrBindingMismatch
		}
		for i, row := range state.Rows {
			if row.Device.ID != p.WideOwners[i] || row.Phase != desktopPolicyEnrolled || row.RevokeIntent || row.Prepared != nil || row.GrantDigest != ([32]byte{}) || row.EntitlementStart != 0 || row.EntitlementUntil != 0 || at < row.Device.CredentialNotBefore || at >= row.Device.CredentialExpiresAt {
				return ErrBindingMismatch
			}
		}
		var e error
		proof, e = wirepeer.SignRoadmapAuthorityV3Commission(p, f, s.signer)
		if e == nil {
			floor = f
		}
		return e
	})
	if result != nil {
		return wirepeer.RoadmapAuthorityV3Commission{}, wirepeer.RoadmapACPRetentionFloorV2{}, result
	}
	return
}

func commissionedRouteMatches(route, in AcquireRequest) bool {
	k, want := in.Key, route.Key
	return !(in.Intent.ServiceIdentity != route.Intent.ServiceIdentity || k.ServiceDigest != want.ServiceDigest || k.SourceOperator != want.SourceOperator || k.Profile != want.Profile || k.SourceEdge != want.SourceEdge || k.TargetOperator != want.TargetOperator || k.TargetEdgeSetDigest != want.TargetEdgeSetDigest || k.Transport != want.Transport || k.Port != want.Port || k.PolicyHash != want.PolicyHash || k.PolicyGeneration != want.PolicyGeneration || k.AuthorityGeneration != want.AuthorityGeneration || k.TSGeneration != want.TSGeneration || k.WorkloadDigest != want.WorkloadDigest || k.WorkloadGeneration != want.WorkloadGeneration || in.Intent.RecordSequence != route.Intent.RecordSequence)
}

func commissionedAcquireMatches(p wirepeer.RoadmapAuthorityV3Profile, route AcquireRequest, r wirepeer.RoadmapAuthorityV3Row, req VerifiedACPRequest, at uint64) (AcquireRequest, error) {
	in, ok := req.Acquire()
	if !ok || req.Operation() != ACPOperationAcquire || req.Digest() == ([32]byte{}) || req.RequestID() == (RequestID{}) || req.RequestID() != in.RequestID || req.DeadlineUnix() != in.DeadlineUnix || at >= req.DeadlineUnix() || req.SourceOperator() != p.SourceOperator || req.Profile() != p.SourceProfile || req.DeviceID() != r.Owner || req.DeviceID() != in.Device.ID || req.DeviceGeneration() != in.Device.CredentialGeneration || req.AuthorityGeneration() != in.Key.AuthorityGeneration || in.Key.DeviceID != r.Owner || in.Key.DeviceGeneration != req.DeviceGeneration() || sha256.Sum256(r.Proof[:]) != [32]byte(in.Key.ProofThumbprint) {
		return AcquireRequest{}, ErrBindingMismatch
	}
	if !commissionedRouteMatches(route, in) {
		return AcquireRequest{}, ErrBindingMismatch
	}
	return validateAcquireRequest(in, Limits{MaxRequestBytes: maxACPAcquireRequestBodySize, MaxServiceIdentityBytes: 64})
}

// Only a real authenticated Acquire and the exact issuer-signed artifact
// corresponding to its already-issued durable row can produce this proof.
// The artifact is transient input; no raw grants enter the stored evidence.
func (s *desktopMultiPolicyStore) signCommissionedFirstGrant(ctx context.Context, gatewayDir string, p wirepeer.RoadmapAuthorityV3Profile, route AcquireRequest, prior [32]byte, r wirepeer.RoadmapAuthorityV3Row, priorFloor wirepeer.RoadmapACPRetentionFloorV2, req VerifiedACPRequest, wire, issuerKID []byte, anchorPin [32]byte, provider retentionReadbackProvider, clock func() uint64) (proof wirepeer.RoadmapAuthorityV3FirstGrant, floor wirepeer.RoadmapACPRetentionFloorV2, result error) {
	if s == nil || s.desktopPolicyStore == nil || !s.sourceV2ConfigOK(gatewayDir, sourceAuthorityV3Config(p)) || prior == ([32]byte{}) || r.Generation != 1 || r.Owner == ([32]byte{}) || r.Device == ([32]byte{}) || r.Proof == ([32]byte{}) || r.Current == ([32]byte{}) || r.Deadline <= 0 || r.HardDeadline < r.Deadline || len(issuerKID) == 0 || len(issuerKID) > 64 || len(wire) == 0 || len(wire) > maxACPAcquireRequestBodySize || sha256.Sum256(wire) != r.Current {
		return proof, floor, ErrBindingMismatch
	}
	result = s.withCommissionedSource(ctx, p, route, anchorPin, provider, clock, func(state desktopMultiPolicySnapshot, f wirepeer.RoadmapACPRetentionFloorV2, at uint64) error {
		in, e := commissionedAcquireMatches(p, route, r, req, at)
		if e != nil {
			return e
		}
		sign1, e := parseRouteGrantSign1(wire)
		if e != nil || !bytes.Equal(sign1.kid, issuerKID) || sign1.verify(p.Issuer) != nil {
			return ErrSignatureFailure
		}
		value, e := decodeCBORExact(sign1.payload, defaultCBORLimits())
		fields, ok := value.(map[uint64]any)
		if e != nil || !ok || fields[0] != uint64(1) || verifyRouteGrantFields(fields, VerificationContext{Key: in.Key, Intent: in.Intent, NowUnix: at}) != nil {
			return ErrBindingMismatch
		}
		issuedAt, ok := fields[11].(uint64)
		if !ok || issuedAt == 0 || !validUnixTime(issuedAt) || in.Intent.ExpiresAt != uint64(r.Deadline) {
			return ErrBindingMismatch
		}
		var credential uint64
		for _, row := range state.Rows {
			if row.Device.ID == r.Owner && row.Device == in.Device && row.Phase == desktopPolicyIssued && !row.RevokeIntent && row.Prepared == nil && row.PreviousDigest == nil && row.effectiveLeaseGeneration() == 1 && row.GrantDigest == r.Current && row.IssuedAt == issuedAt && row.IssuedUntil == uint64(r.Deadline) && row.EntitlementUntil == uint64(r.HardDeadline) && row.EntitlementStart <= issuedAt && at >= row.Device.CredentialNotBefore && at < row.Device.CredentialExpiresAt && at < row.IssuedUntil && row.EntitlementUntil <= row.Device.CredentialExpiresAt {
				credential = row.Device.CredentialExpiresAt
				break
			}
		}
		if credential == 0 {
			return ErrBindingMismatch
		}
		proof, e = wirepeer.SignRoadmapAuthorityV3FirstGrant(gatewayDir, p, prior, r, priorFloor, f, int64(issuedAt), int64(credential), s.signer)
		if e == nil {
			floor = f
		}
		return e
	})
	if result != nil {
		return wirepeer.RoadmapAuthorityV3FirstGrant{}, wirepeer.RoadmapACPRetentionFloorV2{}, result
	}
	return
}
