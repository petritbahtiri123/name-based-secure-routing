//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func (o *commissionedSourceAuthority) readback(c context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
	return o.trust.readback(c, ch)
}

func (o *commissionedSourceAuthority) observeAnchoredLocked(ctx context.Context) error {
	if e := o.currentHeadLocked(ctx); e != nil {
		return e
	}
	state, e := o.store.observe(ctx, o.now())
	if e != nil {
		return o.fail(e)
	}
	_, e = o.syncHeadLocked(ctx, state.Revision)
	return e
}

func sameCommissionedFloor(a, b wirepeer.RoadmapACPRetentionFloorV2) bool {
	return a.SourceOperator == b.SourceOperator && a.Profile == b.Profile && a.Generation == b.Generation && a.Checkpoint == b.Checkpoint && bytes.Equal(a.SignedEvidence, b.SignedEvidence)
}

// The trusted commissioning control path pins exactly one profile and tracks
// its last signed source floor. No request can replace this roster or profile.
func (o *commissionedSourceAuthority) commission(ctx context.Context, p wirepeer.RoadmapAuthorityV3Profile) (wirepeer.RoadmapAuthorityV3Commission, wirepeer.RoadmapACPRetentionFloorV2, error) {
	var z wirepeer.RoadmapAuthorityV3Commission
	var zf wirepeer.RoadmapACPRetentionFloorV2
	if o == nil || ctx == nil || ctx.Err() != nil {
		return z, zf, ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	if o.bindings != nil || p.Anchor != o.trust.configuration().AnchorPin || p.Clock != o.trust.configuration().ClockPin || p.Issuer != o.issuerPin {
		return z, zf, ErrBindingMismatch
	}
	if e := o.observeAnchoredLocked(ctx); e != nil {
		return z, zf, e
	}
	roster, f, e := o.store.signCommissionedRoster(ctx, p, o.route, o.head.Pin, o.readback, o.now)
	if e != nil {
		return z, zf, e
	}
	o.profile = p
	o.gatewayFloor = f
	o.bindings = make(map[[32]byte]wirepeer.RoadmapAuthorityV3Row, desktopMultiPolicyCapacity)
	return roster, f, nil
}

func (o *commissionedSourceAuthority) firstGrant(ctx context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, prior [32]byte, r wirepeer.RoadmapAuthorityV3Row, wire []byte) (wirepeer.RoadmapAuthorityV3FirstGrant, wirepeer.RoadmapACPRetentionFloorV2, error) {
	var z wirepeer.RoadmapAuthorityV3FirstGrant
	var zf wirepeer.RoadmapACPRetentionFloorV2
	if o == nil || ctx == nil || ctx.Err() != nil {
		return z, zf, ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	ev, ok := o.evidence[r.Owner]
	if o.bindings == nil || p != o.profile || !ok || ev.Digest != r.Current || o.bindings[r.Owner].Owner != ([32]byte{}) || len(o.bindings) >= desktopMultiPolicyCapacity {
		return z, zf, ErrBindingMismatch
	}
	if e := o.observeAnchoredLocked(ctx); e != nil {
		return z, zf, e
	}
	first, f, e := o.store.signCommissionedFirstGrant(ctx, dir, p, o.route, prior, r, o.gatewayFloor, ev.Request, wire, o.kid, o.head.Pin, o.readback, o.now)
	if e != nil {
		return z, zf, e
	}
	o.bindings[r.Owner] = r
	o.gatewayFloor = f
	return first, f, nil
}

func (o *commissionedSourceAuthority) renewalEvidence(d wirepeer.RoadmapAuthorityV3Decision, wire []byte, at uint64) (AcquireRequest, error) {
	zero := AcquireRequest{}
	ev, ok := o.evidence[d.Owner]
	bound := o.bindings[d.Owner]
	if !ok || ev.Digest != d.Successor || len(wire) == 0 || len(wire) > maxACPAcquireRequestBodySize || sha256.Sum256(wire) != d.Successor || bound.Owner != d.Owner || bound.Device != d.Request.Device || bound.Proof != d.Request.Proof || d.Request.Service != o.profile.Service || d.Deadline <= 0 {
		return zero, ErrBindingMismatch
	}
	req := ev.Request
	renew, ok := req.Renew()
	in := renew.AcquireRequest
	if !ok || req.Operation() != ACPOperationRenew || req.Digest() == ([32]byte{}) || req.RequestID() != in.RequestID || req.DeadlineUnix() != in.DeadlineUnix || req.DeviceID() != d.Owner || req.DeviceID() != in.Device.ID || req.DeviceGeneration() != in.Device.CredentialGeneration || req.AuthorityGeneration() != in.Key.AuthorityGeneration || in.Key.DeviceID != d.Owner || in.Key.DeviceGeneration != req.DeviceGeneration() || req.SourceOperator() != o.profile.SourceOperator || req.Profile() != o.profile.SourceProfile || [32]byte(renew.PreviousGrant) != d.Request.Previous || sha256.Sum256(d.Request.Proof[:]) != [32]byte(in.Key.ProofThumbprint) || !commissionedRouteMatches(o.route, in) || in.Intent.ExpiresAt != uint64(d.Deadline) || at >= req.DeadlineUnix() {
		return zero, ErrBindingMismatch
	}
	sign1, e := parseRouteGrantSign1(wire)
	if e != nil || !bytes.Equal(sign1.kid, o.kid) || sign1.verify(o.issuerPin) != nil {
		return zero, ErrSignatureFailure
	}
	raw, e := decodeCBORExact(sign1.payload, defaultCBORLimits())
	fields, ok := raw.(map[uint64]any)
	if e != nil || !ok || fields[0] != uint64(1) || fields[11] != d.IssuedAt || verifyRouteGrantFields(fields, VerificationContext{Key: in.Key, Intent: in.Intent, NowUnix: at}) != nil {
		return zero, ErrBindingMismatch
	}
	return in, nil
}

// Confirm only a gateway-applied successor that matches the original signed
// ACP renewal, exact issuer artifact and independently read prepared row.
func (o *commissionedSourceAuthority) confirmRenewal(ctx context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, applied wirepeer.RoadmapAuthorityV3Applied, d wirepeer.RoadmapAuthorityV3Decision, wire []byte) (wirepeer.RoadmapAuthorityV3Outcome, wirepeer.RoadmapACPRetentionFloorV2, error) {
	var z wirepeer.RoadmapAuthorityV3Outcome
	var zf wirepeer.RoadmapACPRetentionFloorV2
	if o == nil || ctx == nil || ctx.Err() != nil {
		return z, zf, ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	if o.bindings == nil || p != o.profile || applied.Body.PriorSourceFloor != o.gatewayFloor.Generation || applied.Body.PriorSourceCheckpoint != o.gatewayFloor.Checkpoint || !o.store.sourceV2ConfigOK(dir, sourceAuthorityV3Config(p)) || wirepeer.VerifyRoadmapAuthorityV3Applied(dir, p, pin, applied, d) != nil {
		return z, zf, ErrBindingMismatch
	}
	if e := o.observeAnchoredLocked(ctx); e != nil {
		return z, zf, e
	}
	var revision AuthorityGeneration
	var at uint64
	rowMatches := func(state desktopMultiPolicySnapshot, now uint64, want string) error {
		in, e := o.renewalEvidence(d, wire, now)
		if e != nil {
			return e
		}
		for _, row := range state.Rows {
			if row.Device == in.Device && row.Phase == desktopPolicyIssued && !row.RevokeIntent && authorityV3SourceRowLineage(row, applied) == want && applied.Body.HardDeadline > 0 && row.EntitlementUntil == uint64(applied.Body.HardDeadline) && row.EntitlementUntil <= row.Device.CredentialExpiresAt && now >= row.Device.CredentialNotBefore && now < row.Device.CredentialExpiresAt && now < row.IssuedUntil {
				return nil
			}
		}
		return ErrBindingMismatch
	}
	e := o.store.withCommissionedSource(ctx, p, o.route, o.head.Pin, o.readback, o.now, func(state desktopMultiPolicySnapshot, _ wirepeer.RoadmapACPRetentionFloorV2, now uint64) error {
		if e := rowMatches(state, now, "prepared"); e != nil {
			return e
		}
		revision, at = state.Revision, now
		return nil
	})
	if e != nil {
		return z, zf, e
	}
	// CAS exact revision from durable readback; any external mutation fences
	// this source rather than re-issuing or claiming the successor committed.
	state, e := o.store.confirmSuccessor(ctx, revision, at, d.Owner, d.Request.Previous, d.Successor, d.Request.Generation)
	if e != nil {
		return z, zf, o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, state.Revision); e != nil {
		return z, zf, e
	}
	var committed wirepeer.RoadmapACPRetentionFloorV2
	checkCommitted := func(snapshot desktopMultiPolicySnapshot, f wirepeer.RoadmapACPRetentionFloorV2, now uint64) error {
		if snapshot.Revision != state.Revision {
			return ErrFloorInvalid
		}
		if e := rowMatches(snapshot, now, "committed"); e != nil {
			return e
		}
		if committed.Generation != 0 && !sameCommissionedFloor(committed, f) {
			return ErrFloorInvalid
		}
		committed = f
		return nil
	}
	if e = o.store.withCommissionedSource(ctx, p, o.route, o.head.Pin, o.readback, o.now, checkCommitted); e != nil {
		return z, zf, o.fail(e)
	}
	// An opaque signer can be external. Sign outside the durable source
	// locks, then verify both heads again before releasing the outcome.
	out, e := wirepeer.SignRoadmapAuthorityV3CommissionedOutcome(dir, p, pin, applied, d, committed, o.store.signer)
	if e != nil {
		return z, zf, o.fail(e)
	}
	if e = o.store.withCommissionedSource(ctx, p, o.route, o.head.Pin, o.readback, o.now, checkCommitted); e != nil {
		return z, zf, o.fail(e)
	}
	if wirepeer.VerifyRoadmapAuthorityV3Applied(dir, p, pin, applied, d) != nil {
		return z, zf, o.fail(ErrBindingMismatch)
	}
	o.gatewayFloor = committed
	return out, committed, nil
}

// Only the exact current signed terminal checkpoint for an explicitly
// revoking single lineage can commit ordinary withdrawal. Pending pairs use
// the separate existing V3 signed-expectation recovery path.
func (o *commissionedSourceAuthority) confirmTerminal(ctx context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, t wirepeer.RoadmapAuthorityV3Terminal, owner, digest [32]byte) error {
	if o == nil || ctx == nil || ctx.Err() != nil {
		return ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	if o.bindings == nil || p != o.profile || o.bindings[owner].Owner != owner || owner == ([32]byte{}) || !o.store.sourceV2ConfigOK(dir, sourceAuthorityV3Config(p)) || wirepeer.VerifyRoadmapAuthorityV3Terminal(dir, p, pin, t, owner, digest) != nil {
		return ErrBindingMismatch
	}
	if e := o.observeAnchoredLocked(ctx); e != nil {
		return e
	}
	var revision AuthorityGeneration
	var at uint64
	check := func(state desktopMultiPolicySnapshot, revoked bool) error {
		for _, row := range state.Rows {
			if row.Device.ID == owner && ((!revoked && row.Phase == desktopPolicyRevoking) || (revoked && row.Phase == desktopPolicyRevoked)) && row.RevokeIntent && row.Prepared == nil && row.GrantDigest == digest {
				return nil
			}
		}
		return ErrBindingMismatch
	}
	e := o.store.withCommissionedSource(ctx, p, o.route, o.head.Pin, o.readback, o.now, func(s desktopMultiPolicySnapshot, _ wirepeer.RoadmapACPRetentionFloorV2, now uint64) error {
		if e := check(s, false); e != nil {
			return e
		}
		revision, at = s.Revision, now
		return nil
	})
	if e != nil {
		return e
	}
	state, e := o.store.confirmWithdrawal(ctx, revision, at, owner, digest)
	if e != nil {
		return o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, state.Revision); e != nil {
		return e
	}
	e = o.store.withCommissionedSource(ctx, p, o.route, o.head.Pin, o.readback, o.now, func(s desktopMultiPolicySnapshot, _ wirepeer.RoadmapACPRetentionFloorV2, _ uint64) error {
		if s.Revision != state.Revision {
			return ErrFloorInvalid
		}
		return check(s, true)
	})
	if e != nil {
		return o.fail(e)
	}
	if wirepeer.VerifyRoadmapAuthorityV3Terminal(dir, p, pin, t, owner, digest) != nil {
		return o.fail(ErrBindingMismatch)
	}
	delete(o.evidence, owner)
	return nil
}
