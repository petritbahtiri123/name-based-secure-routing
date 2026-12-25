//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
)

// Public expected gate-side binding from the independently held pending
// lease/receipt and current signed checkpoint. The source responder does not
// provide these expected values. This adapter validates existing V2 lineage
// proof format under legacy proof revision bounds only; it cannot yet verify
// a compacted gateway checkpoint or V3 revisions above the legacy ceiling.
type compactV3ExpectedEvidence struct {
	Profile                                                 [32]byte
	Proof                                                   RoadmapACPCommitProof
	Owner, Current, Candidate, Device, ClientProof, Binding [32]byte
	Session, Channel                                        [16]byte
	Generation                                              uint64
	PriorDeadline, CandidateDeadline, HardDeadline          int64
	Gateway                                                 RoadmapACPCommitRecoveryContext
	Head                                                    RoadmapACPRetentionHeadV2
	Challenge                                               RoadmapACPRetentionChallengeV2
	PreviousSource, PreviousGateway                         uint64
	PreviousClock                                           RoadmapACPRetentionClockFloorV2
}
type compactV3VerifiedEvidence struct {
	Request, Session, Channel                                 [16]byte
	Device, ClientProof, Binding                              [32]byte
	Profile, Owner, Prior, Successor, PendingRef, AcceptedRef [32]byte
	Generation, GatewayRevision, SourceRevision               uint64
	PriorDeadline, Deadline                                   uint64
	Clock                                                     RoadmapACPRetentionClockFloorV2
}

func compactV3OwnerKnown(p compactRetentionProfileV3, owner [32]byte) bool {
	if owner == ([32]byte{}) || int(p.OwnerCount) > len(p.Owners) {
		return false
	}
	for i := 0; i < int(p.OwnerCount); i++ {
		if p.Owners[i] == owner {
			return true
		}
	}
	return false
}
func compactV3EvidenceRef(domain string, v any) ([32]byte, error) {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > acpRetentionRecordV2Max {
		return [32]byte{}, errLiveLab
	}
	return sha256.Sum256(append([]byte("NBSR compact retention proof v3/"+domain+"\x00"), raw...)), nil
}

// Verify only a typed reservation reference. No grant, activation, release,
// or renewal takes place here. The actual v2 gate still independently checks
// and persists its proof, and denies any late or invalid confirmation.
func compactV3VerifyEvidence(p compactRetentionProfileV3, x compactV3ExpectedEvidence, ack RoadmapACPCommitOutcome, readback []byte) (compactV3VerifiedEvidence, error) {
	var zero compactV3VerifiedEvidence
	profile, e := compactV3ProfileID(p)
	r := x.Gateway
	pin := r.Anchor
	d, ok := acpSuccessorDecisionFor(x.Proof.Body)
	if e != nil || profile != x.Profile || !ok || !compactV3OwnerKnown(p, x.Owner) || !validACPCommitProof(x.Proof, p.Gateway) || verifyACPCommitOutcome(ack, x.Proof, p.Gateway, p.Source) != nil ||
		d.Owner != x.Owner || d.Request.Previous != x.Current || d.Successor != x.Candidate || d.Request.Device != x.Device || d.Request.Proof != x.ClientProof || d.Request.Binding != x.Binding ||
		d.Request.Session != x.Session || d.Request.Channel != x.Channel || d.Request.Generation != x.Generation || d.Request.Installation != p.Installation || d.Request.Service != p.Service ||
		x.PriorDeadline <= 0 || x.CandidateDeadline != d.Deadline || d.Deadline <= x.PriorDeadline || x.Proof.Body.AcceptedAt >= x.PriorDeadline || x.HardDeadline < d.Deadline ||
		pin.Installation != p.Installation || pin.Operator != p.Operator || pin.ReceiptPin != p.Gateway || pin.Issuer != p.Issuer || pin.Policy != p.Policy || pin.Scope != p.GatewayScope ||
		r.SourcePin != p.Source || r.Service != p.Service || pin.Revision != d.Revision || pin.Snapshot != x.Proof.Body.ACP.Snapshot || pin.Checkpoint != *x.Proof.Body.ACP.Checkpoint ||
		ack.SourceRevision <= x.PreviousSource || d.Revision <= x.PreviousGateway || x.Head.Floor.Generation != ack.SourceRevision {
		return zero, errLiveLab
	}
	// Existing public signed checkpoint/current+floor verifier. A proof is
	// provisional here: absence of a stored ACK is not source noncommit.
	rows, e := VerifyRoadmapACPCommitRecovery(r)
	if e != nil {
		return zero, e
	}
	seen := false
	for _, row := range rows {
		if !compactV3OwnerKnown(p, row.Decision.Owner) {
			return zero, errLiveLab
		}
		if row.Decision == d {
			if row.SourceRevision != 0 || seen {
				return zero, errLiveLab
			}
			seen = true
		}
	}
	if !seen {
		return zero, errLiveLab
	}
	// Re-read exact independently pinned checkpoint to constrain the owner
	// inventory, and verify that only the exact candidate is currently pinned.
	raw, e := readColdCheckpoint(r.CheckpointDir)
	var cp coldCheckpoint
	if e != nil || sha256.Sum256(raw) != pin.Checkpoint || json.Unmarshal(raw, &cp) != nil || coldPinFor(cp.Body, raw) != pin {
		return zero, errLiveLab
	}
	have := false
	for _, row := range cp.Body.RenewalPins {
		b := row.Admission
		if !compactV3OwnerKnown(p, b.Owner) {
			return zero, errLiveLab
		}
		if b.Owner == x.Owner {
			if have || row.Generation != d.Generation || b.Digest != x.Candidate || b.Leaf != x.Device || b.Proof != x.ClientProof || b.Expires != x.CandidateDeadline {
				return zero, errLiveLab
			}
			have = true
		}
	}
	if !have {
		return zero, errLiveLab
	}
	cfg := RoadmapACPRetentionConfigV2{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source, AnchorPin: p.Anchor, ClockPin: p.Clock}
	clock, e := VerifyRoadmapACPRetentionV2(cfg, x.Head, ack.SourceRevision, x.Challenge, readback, x.PreviousClock)
	if e != nil || clock.Lower < uint64(x.Proof.Body.AcceptedAt) || clock.Upper >= uint64(x.PriorDeadline) || clock.Upper >= uint64(x.CandidateDeadline) {
		return zero, errLiveLab
	}
	pending, e := compactV3EvidenceRef("pending", struct {
		Profile       [32]byte
		Proof         RoadmapACPCommitProof
		PriorDeadline int64
	}{profile, x.Proof, x.PriorDeadline})
	if e != nil {
		return zero, e
	}
	accepted, e := compactV3EvidenceRef("accepted", struct {
		Pending, Head, ReadbackHash [32]byte
		ACK                         RoadmapACPCommitOutcome
		Challenge                   RoadmapACPRetentionChallengeV2
		Clock                       RoadmapACPRetentionClockFloorV2
	}{pending, x.Head.Pin, sha256.Sum256(readback), ack, x.Challenge, clock})
	if e != nil {
		return zero, e
	}
	return compactV3VerifiedEvidence{Request: d.Request.Request, Session: x.Session, Channel: x.Channel, Device: x.Device, ClientProof: x.ClientProof, Binding: x.Binding, Profile: profile, Owner: x.Owner, Prior: x.Current, Successor: x.Candidate, PendingRef: pending, AcceptedRef: accepted, Generation: d.Generation, GatewayRevision: d.Revision, SourceRevision: ack.SourceRevision, PriorDeadline: uint64(x.PriorDeadline), Deadline: uint64(x.CandidateDeadline), Clock: clock}, nil
}

// Joined lab only: exercise the public verifier against a genuine gateway
// applied receipt, independently provisioned source/anchor/clock roles and
// actual live predecessor/candidate state, not a fabricated proof body.
func compactV3CheckJoinedEvidence(ctx context.Context, a *splitMultiAuthority, ids [][32]byte, head RoadmapACPRetentionHeadV2, ch RoadmapACPRetentionChallengeV2, ack RoadmapACPCommitOutcome, raw []byte, durable *compactV3JoinedDurable) error {
	var x compactV3ExpectedEvidence
	var pendingRef *acpPendingV2Confirmation
	a.mu.Lock()
	if len(a.acpRenewal.pendingV2) != 1 {
		a.mu.Unlock()
		return fmt.Errorf("V3 one pending joined fixture: %w", errLiveLab)
	}
	for _, p := range a.acpRenewal.pendingV2 {
		pendingRef = p
		l := p.lease
		if l == nil || p.next == nil || p.next.binding.ACPOwner == nil {
			a.mu.Unlock()
			return errLiveLab
		}
		x = compactV3ExpectedEvidence{Proof: p.proof, Owner: *p.next.binding.ACPOwner, Current: l.current, Candidate: p.next.binding.Digest, Device: l.device, ClientProof: l.proof, Binding: l.binding, Session: l.session, Channel: l.channel, Generation: l.generation, PriorDeadline: l.deadline, CandidateDeadline: p.next.binding.Expires, HardDeadline: l.hard, Head: head, Challenge: ch, PreviousSource: a.acpRenewal.lastSourceRevision, PreviousGateway: a.acpRenewal.lastGatewayCommitRevision, PreviousClock: a.acpRenewal.lastRetentionClockV2}
	}
	cfg := a.acpRenewal.retentionV2.Config
	profile := compactRetentionProfileV3{Version: compactV3ProfileName, Installation: a.gate.installation, Scope: cfg.Scope, GatewayScope: coldScopeDigest(a.gate.routeScope()), Policy: a.acpRenewal.policy, SourceOperator: cfg.SourceOperator, SourceProfile: cfg.Profile, Service: a.gate.routeScope().service, Operator: [32]byte(a.gate.operator), Gateway: [32]byte(a.acpRenewal.pin), Issuer: [32]byte(a.acpRenewal.issuer), Source: cfg.SourcePin, Anchor: cfg.AnchorPin, Clock: cfg.ClockPin, OwnerCount: uint8(len(ids))}
	if len(ids) > len(profile.Owners) {
		a.mu.Unlock()
		return errLiveLab
	}
	copy(profile.Owners[:], ids)
	sort.Slice(profile.Owners[:len(ids)], func(i, j int) bool { return bytes.Compare(profile.Owners[i][:], profile.Owners[j][:]) < 0 })
	x.Gateway = RoadmapACPCommitRecoveryContext{SourcePin: a.acpRenewal.sourcePin, Capacity: a.registry.capacity, Service: profile.Service, CheckpointDir: a.gate.cold.dir, FloorDir: a.gate.floor, OutcomeDir: a.acpRenewal.commitDir}
	a.mu.Unlock()
	pin, e := a.gate.coldPin()
	if e != nil {
		return e
	}
	x.Gateway.Anchor = pin
	x.Profile, e = compactV3ProfileID(profile)
	if e != nil {
		return e
	}
	verified, e := compactV3VerifyEvidence(profile, x, ack, raw)
	if e != nil || verified.Owner != x.Owner || verified.Prior != x.Current || verified.Successor != x.Candidate || verified.PendingRef == ([32]byte{}) || verified.AcceptedRef == ([32]byte{}) || verified.PendingRef == verified.AcceptedRef {
		return fmt.Errorf("V3 genuine joined proof rejected: %w", errLiveLab)
	}
	// Authenticated reference generation itself cannot grant access, and
	// reserving it in private inventory has no activation/release semantics.
	st, e := newCompactV3Reservations(profile)
	if e != nil {
		return e
	}
	pending, changed, e := compactV3Reserve(profile, st, x.Owner, compactV3Pending, verified.PendingRef)
	if e != nil || !changed {
		return errLiveLab
	}
	retained, changed, e := compactV3Reserve(profile, pending, x.Owner, compactV3History, verified.AcceptedRef)
	if e != nil || !changed || !validCompactV3Reservations(profile, retained) {
		return errLiveLab
	}
	deny := func(name string, p compactRetentionProfileV3, y compactV3ExpectedEvidence, a RoadmapACPCommitOutcome, b []byte) error {
		got, e := compactV3VerifyEvidence(p, y, a, b)
		if e == nil || got != (compactV3VerifiedEvidence{}) {
			return fmt.Errorf("V3 negative %s accepted: %w", name, errLiveLab)
		}
		return nil
	}
	for _, test := range []struct {
		name   string
		mutate func(*compactRetentionProfileV3)
	}{
		{"version", func(q *compactRetentionProfileV3) { q.Version = "legacy" }},
		{"installation", func(q *compactRetentionProfileV3) { q.Installation[0] ^= 1 }},
		{"service", func(q *compactRetentionProfileV3) { q.Service = "foreign.example" }},
		{"policy", func(q *compactRetentionProfileV3) { q.Policy[0] ^= 1 }},
		{"issuer", func(q *compactRetentionProfileV3) { q.Issuer[0] ^= 1 }},
		{"gateway scope", func(q *compactRetentionProfileV3) { q.GatewayScope[0] ^= 1 }},
		{"source scope", func(q *compactRetentionProfileV3) { q.Scope[0] ^= 1 }},
		{"source operator", func(q *compactRetentionProfileV3) { q.SourceOperator = "foreign" }},
		{"source profile", func(q *compactRetentionProfileV3) { q.SourceProfile = "foreign" }},
		{"anchor pin", func(q *compactRetentionProfileV3) { q.Anchor[0] ^= 1 }},
		{"clock pin", func(q *compactRetentionProfileV3) { q.Clock[0] ^= 1 }},
	} {
		q := profile
		test.mutate(&q)
		y := x
		if qid, qe := compactV3ProfileID(q); qe == nil {
			y.Profile = qid
		}
		if e = deny(test.name, q, y, ack, raw); e != nil {
			return e
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(*compactV3ExpectedEvidence)
	}{
		{"owner", func(y *compactV3ExpectedEvidence) { y.Owner[0] ^= 1 }},
		{"current", func(y *compactV3ExpectedEvidence) { y.Current[0] ^= 1 }},
		{"candidate", func(y *compactV3ExpectedEvidence) { y.Candidate[0] ^= 1 }},
		{"generation", func(y *compactV3ExpectedEvidence) { y.Generation++ }},
		{"session", func(y *compactV3ExpectedEvidence) { y.Session[0] ^= 1 }},
		{"binding", func(y *compactV3ExpectedEvidence) { y.Binding[0] ^= 1 }},
		{"head", func(y *compactV3ExpectedEvidence) { y.Head.Pin[0] ^= 1 }},
		{"nonce", func(y *compactV3ExpectedEvidence) { y.Challenge.Nonce[0] ^= 1 }},
		{"source replay", func(y *compactV3ExpectedEvidence) { y.PreviousSource = ack.SourceRevision }},
		{"gateway replay", func(y *compactV3ExpectedEvidence) { y.PreviousGateway = verified.GatewayRevision }},
		{"clock replay", func(y *compactV3ExpectedEvidence) { y.PreviousClock = verified.Clock }},
		{"prior expiry", func(y *compactV3ExpectedEvidence) { y.PriorDeadline = int64(verified.Clock.Upper) }},
		{"checkpoint", func(y *compactV3ExpectedEvidence) { y.Gateway.Anchor.Checkpoint[0] ^= 1 }},
		{"receipt", func(y *compactV3ExpectedEvidence) { y.Proof.ReceiptDigest[0] ^= 1 }},
	} {
		y := x
		test.mutate(&y)
		if e = deny(test.name, profile, y, ack, raw); e != nil {
			return e
		}
	}
	// Valid alternate profile inventory with same role pins cannot
	// silently replace the independently held profile fingerprint.
	alternate := profile
	alternate.OwnerCount = 3
	alternate.Owners[2] = [32]byte{255}
	sort.Slice(alternate.Owners[:3], func(i, j int) bool { return bytes.Compare(alternate.Owners[i][:], alternate.Owners[j][:]) < 0 })
	if e = deny("cross-profile pin", alternate, x, ack, raw); e != nil {
		return e
	}
	bad := ack
	bad.Signature[0] ^= 1
	if e = deny("source ACK", profile, x, bad, raw); e != nil {
		return e
	}
	tampered := bytes.Clone(raw)
	tampered[len(tampered)/2] ^= 1
	if e = deny("readback", profile, x, ack, tampered); e != nil {
		return e
	}
	if durable != nil {
		// Prove provider/filesystem work is outside both actual mutation locks.
		if !a.mu.TryLock() {
			return errLiveLab
		}
		a.mu.Unlock()
		if !a.gate.mu.TryLock() {
			return errLiveLab
		}
		a.gate.mu.Unlock()
		if e = durable.commit(ctx, profile, a.gate.withdrawalSigner, x, ack, raw, verified); e != nil {
			return e
		}
		if a.gate.compactAdmissionV3 != nil {
			candidate, e := durable.admissionCandidate(profile, verified)
			if e != nil {
				return e
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			// The pending owner may have been revoked during independent I/O.
			if ctx.Err() != nil || a.acpRenewal.pendingV2[fmt.Sprintf("%x", x.Owner)] != pendingRef || pendingRef == nil || pendingRef.compactV3 != nil {
				return errLiveLab
			}
			pendingRef.compactV3 = candidate
		}
	}
	return nil
}

// Public source-side preview: exact retained ACK and clock readback from
// the source role, independent prior deadline and prior sidecar state. This
// validates genesis/reservation/promotion; a nonempty replay commitment
// requires the separately expected authenticated prior gateway readback.
type RoadmapCompactV3NormalIntent struct {
	ACK           RoadmapACPCommitOutcome
	Head          RoadmapACPRetentionHeadV2
	Challenge     RoadmapACPRetentionChallengeV2
	Readback      []byte
	PriorDeadline uint64
}

func PreviewRoadmapCompactV3Normal(p RoadmapCompactV3Profile, prior RoadmapCompactV3Reservations, intent RoadmapCompactV3NormalIntent, recovery ...RoadmapCompactV3RecoveryContext) (RoadmapCompactV3Reservations, [32]byte, error) {
	var zero RoadmapCompactV3Reservations
	var z [32]byte
	profile, e := compactV3ProfileID(p)
	if e != nil {
		return zero, z, e
	}
	ack := intent.ACK
	proof := ack.Proof
	d, ok := acpSuccessorDecisionFor(proof.Body)
	if !ok || !validACPCommitProof(proof, p.Gateway) || verifyACPCommitOutcome(ack, proof, p.Gateway, p.Source) != nil || !compactV3OwnerKnown(p, d.Owner) ||
		d.Request.Installation != p.Installation || d.Request.Service != p.Service || intent.PriorDeadline == 0 || intent.PriorDeadline > roadmapRetentionV2MaxUnix ||
		proof.Body.AcceptedAt >= int64(intent.PriorDeadline) || d.Deadline <= int64(intent.PriorDeadline) || ack.SourceRevision != intent.Head.Floor.Generation {
		return zero, z, errLiveLab
	}
	cfg := RoadmapACPRetentionConfigV2{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source, AnchorPin: p.Anchor, ClockPin: p.Clock}
	clock, e := VerifyRoadmapACPRetentionV2(cfg, intent.Head, ack.SourceRevision, intent.Challenge, intent.Readback, compactV3EffectiveClock(prior))
	if e != nil || clock.Lower < uint64(proof.Body.AcceptedAt) || clock.Upper >= intent.PriorDeadline || clock.Upper >= uint64(d.Deadline) {
		return zero, z, errLiveLab
	}
	if prior == (RoadmapCompactV3Reservations{}) {
		if len(recovery) != 0 {
			return zero, z, errLiveLab
		}
		st, e := newCompactV3Reservations(p)
		return st, profile, e
	}
	if !validCompactV3Reservations(p, prior) || ack.SourceRevision <= max(prior.SourceFloor, prior.RetirementSourceFloor) || d.Revision <= prior.GatewayFloor || len(recovery) > 1 {
		return zero, z, errLiveLab
	}
	var records []compactV3ReplayRecord
	if len(recovery) == 1 {
		old := recovery[0]
		if old.Profile != p {
			return zero, z, errLiveLab
		}
		actual, e := ReadRoadmapCompactV3Promotion(old)
		if e != nil || actual != prior {
			return zero, z, errLiveLab
		}
		var idx compactV3ReplayIndex
		records, idx, e = (compactV3ReplayStore{old.CheckpointDir}).read(p, prior.Replay)
		if e != nil || !compactV3ReplayMatchesState(prior, idx) {
			return zero, z, errLiveLab
		}
		// Read the pinned checkpoint again after loading the exact replay slot.
		if check, e := ReadRoadmapCompactV3Promotion(old); e != nil || check != actual {
			return zero, z, errLiveLab
		}
	} else if prior.Replay.Count != 0 {
		return zero, z, errLiveLab
	}
	pending, e := compactV3EvidenceRef("pending", struct {
		Profile       [32]byte
		Proof         RoadmapACPCommitProof
		PriorDeadline int64
	}{profile, proof, int64(intent.PriorDeadline)})
	if e != nil {
		return zero, z, e
	}
	accepted, e := compactV3EvidenceRef("accepted", struct {
		Pending, Head, ReadbackHash [32]byte
		ACK                         RoadmapACPCommitOutcome
		Challenge                   RoadmapACPRetentionChallengeV2
		Clock                       RoadmapACPRetentionClockFloorV2
	}{pending, intent.Head.Pin, sha256.Sum256(intent.Readback), ack, intent.Challenge, clock})
	if e != nil {
		return zero, z, e
	}
	for _, row := range prior.Owners {
		if row.Owner != d.Owner {
			continue
		}
		if row.Pending == (compactV3Slot{}) {
			st, changed, e := compactV3ReserveWithReplay(p, prior, d.Owner, compactV3Pending, pending, records)
			if e != nil || !changed {
				return zero, z, errLiveLab
			}
			return st, d.Owner, nil
		}
		v := compactV3VerifiedEvidence{Request: d.Request.Request, Session: d.Request.Session, Channel: d.Request.Channel, Device: d.Request.Device, ClientProof: d.Request.Proof, Binding: d.Request.Binding, Profile: profile, Owner: d.Owner, Prior: d.Request.Previous, Successor: d.Successor, PendingRef: pending, AcceptedRef: accepted, Generation: d.Generation, GatewayRevision: d.Revision, SourceRevision: ack.SourceRevision, PriorDeadline: intent.PriorDeadline, Deadline: uint64(d.Deadline), Clock: clock}
		st, changed, e := compactV3PromoteWithReplay(p, prior, v, records)
		if e != nil || !changed {
			return zero, z, errLiveLab
		}
		return st, d.Owner, nil
	}
	return zero, z, errLiveLab
}
