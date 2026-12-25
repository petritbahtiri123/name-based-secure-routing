//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"time"
)

// Lab-only disposition evidence, not permission to prune, renew, or admit.
// The checkpoint and source head pins and nonce must be independently
// expected by the verifier, never inferred from the proof signer.
type RoadmapCompactV3RetirementContext struct {
	Gateway   RoadmapCompactV3RecoveryContext
	Owner     [32]byte
	Source    RoadmapACPRetentionHeadV2
	Challenge RoadmapACPRetentionChallengeV2
}
type RoadmapCompactV3RetirementBody struct {
	Profile, GatewayHead, SourceHead, SourceCheckpoint, Owner                                                                                           [32]byte
	Retired, Pending, Prior, Successor, Current, CurrentPrior                                                                                           [32]byte
	CurrentRequest, RetiredRequest                                                                                                                      [16]byte
	GatewayRevision, SourceRevision, SourceRowRevision, RetiredRevision, RetiredGeneration, CurrentGeneration, PriorDeadline, Deadline, CurrentDeadline uint64
	Clock                                                                                                                                               RoadmapACPRetentionClockFloorV2
	Nonce, ReadbackHash                                                                                                                                 [32]byte
}
type RoadmapCompactV3RetirementProof struct {
	Body      RoadmapCompactV3RetirementBody
	Signature [64]byte
}

// Only the oldest typed record may be considered, while both current and
// prior remain pinned. Require verified source floor and a fresh clock
// interval past BOTH retired deadlines but before the live owner's expiry.
func RoadmapCompactV3RetirementExpected(x RoadmapCompactV3RetirementContext, readback []byte) (RoadmapCompactV3RetirementBody, error) {
	var zero RoadmapCompactV3RetirementBody
	p := x.Gateway.Profile
	st, e := ReadRoadmapCompactV3Promotion(x.Gateway)
	if e != nil || !compactV3OwnerKnown(p, x.Owner) || x.Source.Floor.Generation < max(st.SourceFloor, st.RetirementSourceFloor) {
		return zero, errLiveLab
	}
	cfg := RoadmapACPRetentionConfigV2{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source, AnchorPin: p.Anchor, ClockPin: p.Clock}
	clock, e := VerifyRoadmapACPRetentionV2(cfg, x.Source, x.Source.Floor.Generation, x.Challenge, readback, compactV3EffectiveClock(st))
	if e != nil {
		return zero, errLiveLab
	}
	for _, row := range st.Owners {
		if row.Owner != x.Owner {
			continue
		}
		old, meta, l := row.History[0], row.HistoryMeta[0], row.Lineage
		if row.Pending != (compactV3Slot{}) || row.Terminal != (compactV3Slot{}) || row.Latest == (compactV3Slot{}) || old == (compactV3Slot{}) ||
			!validCompactV3HistoryMeta(meta) || l.Generation < meta.Generation+2 ||
			meta.Prior == l.Current || meta.Prior == l.Prior || meta.Successor == l.Current || meta.Successor == l.Prior ||
			clock.Lower < meta.PriorDeadline || clock.Lower < meta.Deadline || clock.Upper >= l.Deadline {
			return zero, errLiveLab
		}
		return RoadmapCompactV3RetirementBody{
			Profile: st.Profile, GatewayHead: x.Gateway.Expected, SourceHead: x.Source.Pin, SourceCheckpoint: x.Source.Floor.Checkpoint, Owner: x.Owner,
			Retired: old.Reference, Pending: meta.Pending, Prior: meta.Prior, Successor: meta.Successor, Current: l.Current, CurrentPrior: l.Prior, CurrentRequest: l.Request, RetiredRequest: meta.Request,
			GatewayRevision: st.Revision, SourceRevision: x.Source.Floor.Generation, SourceRowRevision: row.LatestMeta.SourceRevision, RetiredRevision: old.Revision, RetiredGeneration: meta.Generation, CurrentGeneration: l.Generation, PriorDeadline: meta.PriorDeadline, Deadline: meta.Deadline, CurrentDeadline: l.Deadline,
			Clock: clock, Nonce: x.Challenge.Nonce, ReadbackHash: sha256.Sum256(readback),
		}, nil
	}
	return zero, errLiveLab
}
func RoadmapCompactV3RetirementSigningBytes(b RoadmapCompactV3RetirementBody) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > 4096 {
		return nil, errLiveLab
	}
	return append([]byte("NBSR lab authenticated active retirement disposition v3\x00"), raw...), nil
}
func VerifyRoadmapCompactV3Retirement(x RoadmapCompactV3RetirementContext, readback []byte, proof RoadmapCompactV3RetirementProof) error {
	b, e := RoadmapCompactV3RetirementExpected(x, readback)
	if e != nil || b != proof.Body {
		return errLiveLab
	}
	msg, e := RoadmapCompactV3RetirementSigningBytes(b)
	if e != nil || !ed25519.Verify(x.Gateway.Profile.Source[:], msg, proof.Signature[:]) {
		return errLiveLab
	}
	return nil
}

// Accepted floors remain tied to the latest accepted ACP proof; retirement
// advances a distinct authenticated clock/source floor. Neither can roll back.
func compactV3EffectiveClock(s compactV3Reservations) RoadmapACPRetentionClockFloorV2 {
	if s.RetirementClockFloor.Sequence > s.ClockFloor.Sequence {
		return s.RetirementClockFloor
	}
	return s.ClockFloor
}
func compactV3DispositionDigest(proof RoadmapCompactV3RetirementProof) ([32]byte, error) {
	raw, e := json.Marshal(proof)
	if e != nil || len(raw) > 8192 {
		return [32]byte{}, errLiveLab
	}
	return sha256.Sum256(append([]byte("NBSR isolated compact retired disposition v3\x00"), raw...)), nil
}

// Internal exact transition; caller MUST first verify the source disposition
// against the independently pinned current signed checkpoint and source head.
func compactV3RetirementTransition(p compactRetentionProfileV3, st compactV3Reservations, records []compactV3ReplayRecord, proof RoadmapCompactV3RetirementProof) (compactV3Reservations, compactV3ReplayRecord, error) {
	var zero compactV3ReplayRecord
	b := proof.Body
	if !validCompactV3Reservations(p, st) || b.Profile != st.Profile || b.GatewayRevision != st.Revision || b.SourceRevision < max(st.SourceFloor, st.RetirementSourceFloor) || !compactV3ClockMonotone(compactV3EffectiveClock(st), b.Clock) {
		return st, zero, errLiveLab
	}
	if _, e := compactV3ReplayForState(p, st, records); e != nil {
		return st, zero, e
	}
	nextRev, ok := compactRevisionAdvance(st.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, false)
	if !ok || len(records) >= compactV3ReplayMaxRecords {
		return st, zero, errLiveLab
	}
	for i, row := range st.Owners {
		if row.Owner != b.Owner {
			continue
		}
		old, m, l := row.History[0], row.HistoryMeta[0], row.Lineage
		if row.Pending != (compactV3Slot{}) || row.Terminal != (compactV3Slot{}) || old == (compactV3Slot{}) || row.Latest == (compactV3Slot{}) ||
			!validCompactV3HistoryMeta(m) || old.Reference != b.Retired || old.Revision != b.RetiredRevision || m.Pending != b.Pending || m.Prior != b.Prior || m.Successor != b.Successor || m.Request != b.RetiredRequest || m.Generation != b.RetiredGeneration || m.Deadline != b.Deadline || m.PriorDeadline != b.PriorDeadline ||
			l.Current != b.Current || l.Prior != b.CurrentPrior || l.Request != b.CurrentRequest || l.Generation != b.CurrentGeneration || l.Deadline != b.CurrentDeadline || row.LatestMeta.SourceRevision != b.SourceRowRevision ||
			l.Generation < m.Generation+2 || m.Prior == l.Current || m.Prior == l.Prior || m.Successor == l.Current || m.Successor == l.Prior || b.Clock.Lower < m.Deadline || b.Clock.Lower < m.PriorDeadline || b.Clock.Upper >= l.Deadline {
			return st, zero, errLiveLab
		}
		d, e := compactV3DispositionDigest(proof)
		if e != nil {
			return st, zero, e
		}
		rec := compactV3ReplayRecord{Owner: row.Owner, Accepted: old.Reference, Pending: m.Pending, Prior: m.Prior, Successor: m.Successor, Disposition: d, Request: m.Request, Generation: m.Generation, RetiredRevision: old.Revision, PruneRevision: nextRev}
		updated := append(append([]compactV3ReplayRecord(nil), records...), rec)
		_, commit, e := compactV3ReplayEncode(p, updated)
		if e != nil {
			return st, zero, e
		}
		next := st
		next.Revision = nextRev
		next.Replay = commit
		next.RetirementSourceFloor, next.RetirementClockFloor = b.SourceRevision, b.Clock
		next.Owners[i].History[0], next.Owners[i].HistoryMeta[0] = row.History[1], row.HistoryMeta[1]
		next.Owners[i].History[1], next.Owners[i].HistoryMeta[1] = compactV3Slot{}, compactV3HistoryMeta{}
		if !validCompactV3Reservations(p, next) {
			return st, zero, errLiveLab
		}
		if _, e = compactV3ReplayForState(p, next, updated); e != nil {
			return st, zero, e
		}
		return next, rec, nil
	}
	return st, zero, errLiveLab
}

// Public source-role preview: independently expected old head and source
// evidence are supplied by that role; proposed checkpoint must equal this
// exact transition before its anchor signature is issued.
func PreviewRoadmapCompactV3Retirement(x RoadmapCompactV3RetirementContext, raw []byte, proof RoadmapCompactV3RetirementProof) (RoadmapCompactV3Reservations, error) {
	var zero RoadmapCompactV3Reservations
	if e := VerifyRoadmapCompactV3Retirement(x, raw, proof); e != nil {
		return zero, e
	}
	st, e := ReadRoadmapCompactV3Promotion(x.Gateway)
	if e != nil {
		return zero, e
	}
	records, _, e := (compactV3ReplayStore{x.Gateway.CheckpointDir}).read(x.Gateway.Profile, st.Replay)
	if e != nil {
		return zero, e
	}
	next, _, e := compactV3RetirementTransition(x.Gateway.Profile, st, records, proof)
	return next, e
}

// Prepare is allowed only to sign a candidate anchor, never to advance the
// source holder's currently accepted pin. Confirm occurs only after the
// gateway has synced and independently verified its new checkpoint/ledger.
// An error after signature/publication is uncertain and fails closed; automatic
// crash recovery of this source pending pin is deliberately not claimed here.
type RoadmapCompactV3RetirementHooks struct {
	Issue       func(context.Context, RoadmapCompactV3RetirementContext) ([]byte, RoadmapCompactV3RetirementProof, error)
	Prepare     func(context.Context, RoadmapCompactV3RetirementContext, []byte, RoadmapCompactV3RetirementProof, RoadmapCompactV3AnchorRequest) ([]byte, error)
	Confirm     func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error
	Verify      func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error
	RefuseFirst bool                                                                     // explicit synthetic fault rehearsal only
	Recover     func(context.Context, RoadmapCompactV3RecoveryContext) ([32]byte, error) // explicit lab lost-confirmation recovery from source-held pending pin
}

func (s compactV3Store) retire(ctx context.Context, p compactRetentionProfileV3, expected [32]byte, g ed25519.PrivateKey, x RoadmapCompactV3RetirementContext, raw []byte, proof RoadmapCompactV3RetirementProof, h RoadmapCompactV3RetirementHooks) ([32]byte, error) {
	var zero [32]byte
	if ctx == nil || ctx.Err() != nil || h.Prepare == nil || h.Confirm == nil || !compactV3GatewayKey(p, g) ||
		x.Gateway != (RoadmapCompactV3RecoveryContext{Profile: p, CheckpointDir: s.CheckpointDir, AnchorDir: s.AnchorDir, Expected: expected}) || proof.Body.CurrentDeadline > roadmapRetentionV2MaxUnix {
		return zero, errLiveLab
	}
	var pin [32]byte
	bounded, cancel := context.WithDeadline(ctx, time.Unix(int64(proof.Body.CurrentDeadline), 0))
	defer cancel()
	e := s.withWriter(func() error {
		st, e := s.read(p, expected)
		if e != nil || bounded.Err() != nil {
			return errLiveLab
		}
		if e = VerifyRoadmapCompactV3Retirement(x, raw, proof); e != nil {
			return e
		}
		records, _, e := (compactV3ReplayStore{s.CheckpointDir}).read(p, st.Replay)
		if e != nil {
			return e
		}
		next, rec, e := compactV3RetirementTransition(p, st, records, proof)
		if e != nil {
			return e
		}
		commit, e := (compactV3ReplayStore{s.CheckpointDir}).stage(p, st.Replay, rec)
		if e != nil || commit != next.Replay || bounded.Err() != nil {
			return errLiveLab
		}
		provider := func(c context.Context, r compactV3AnchorRequest) ([]byte, error) {
			return h.Prepare(c, x, raw, proof, r)
		}
		pin, e = s.publish(bounded, p, expected, next, g, provider)
		if e != nil {
			return e
		}
		recovery := RoadmapCompactV3RecoveryContext{Profile: p, CheckpointDir: s.CheckpointDir, AnchorDir: s.AnchorDir, Expected: pin}
		if e = h.Confirm(bounded, recovery, next); e != nil || bounded.Err() != nil {
			return errLiveLab
		}
		return nil
	})
	if e != nil {
		return zero, e
	}
	return pin, nil
}
func (j *compactV3JoinedDurable) retireAll(ctx context.Context, ids [][32]byte, target int, g ed25519.PrivateKey, expected func(context.Context, uint64) (RoadmapACPRetentionHeadV2, error), h RoadmapCompactV3RetirementHooks) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.quarantined || expected == nil || h.Issue == nil || h.Prepare == nil || h.Confirm == nil || h.Verify == nil || len(ids) != 2 || target < 0 || target > 1 {
		return errLiveLab
	}
	for n, owner := range [][32]byte{ids[target], ids[1-target]} {
		attempts := 1
		if n == 0 && h.RefuseFirst {
			attempts = 2
		}
		for attempt := 0; attempt < attempts; attempt++ {
			st, e := j.store.read(j.profile, j.pin)
			if e != nil {
				return e
			}
			recovery := RoadmapCompactV3RecoveryContext{Profile: j.profile, CheckpointDir: j.store.CheckpointDir, AnchorDir: j.store.AnchorDir, Expected: j.pin}
			head, e := expected(ctx, max(st.SourceFloor, st.RetirementSourceFloor))
			if e != nil {
				return e
			}
			x := RoadmapCompactV3RetirementContext{Gateway: recovery, Owner: owner, Source: head, Challenge: RoadmapACPRetentionChallengeV2{Scope: j.profile.Scope, PriorPin: head.Pin, SourceRevision: head.Floor.Generation, SourceCheckpoint: head.Floor.Checkpoint}}
			if _, e = rand.Read(x.Challenge.Nonce[:]); e != nil {
				return e
			}
			proofCtx, cancel := context.WithTimeout(ctx, acpRetentionProofBudgetV2)
			raw, proof, e := h.Issue(proofCtx, x)
			if e != nil || proofCtx.Err() != nil {
				cancel()
				return errLiveLab
			}
			cancel()
			oldCP, e := readCompactV3Bytes(j.store.CheckpointDir)
			if e != nil {
				return e
			}
			oldHead, e := readCompactV3Bytes(j.store.AnchorDir)
			if e != nil {
				return e
			}
			var wantAfter RoadmapCompactV3Reservations
			if h.Recover != nil && n == 0 && attempt == attempts-1 {
				wantAfter, e = PreviewRoadmapCompactV3Retirement(x, raw, proof)
				if e != nil {
					return e
				}
			}
			pin, e := j.store.retire(ctx, j.profile, j.pin, g, x, raw, proof, h)
			if attempts == 2 && attempt == 0 {
				if e == nil || pin != ([32]byte{}) {
					return errLiveLab
				}
				afterCP, f := readCompactV3Bytes(j.store.CheckpointDir)
				afterHead, z := readCompactV3Bytes(j.store.AnchorDir)
				got, k := j.store.read(j.profile, j.pin)
				if f != nil || z != nil || k != nil || got != st || !bytes.Equal(oldCP, afterCP) || !bytes.Equal(oldHead, afterHead) {
					return errLiveLab
				}
				continue
			}
			if e != nil && h.Recover != nil && n == 0 && attempt == attempts-1 {
				// No inference of the new pin from gateway disk. The source
				// must return its independently authenticated candidate
				// after the old pin actually fails.
				if pin != ([32]byte{}) || wantAfter.Revision == 0 {
					return errLiveLab
				}
				if _, err := j.store.read(j.profile, j.pin); err == nil {
					return errLiveLab
				}
				pin, e = h.Recover(ctx, recovery)
				if e != nil || pin == ([32]byte{}) || pin == j.pin {
					return errLiveLab
				}
				got, err := j.store.read(j.profile, pin)
				if err != nil || got != wantAfter {
					return errLiveLab
				}
			} else if e != nil {
				return e
			}
			j.pin = pin
		}
	}
	st, e := j.store.read(j.profile, j.pin)
	if e != nil || st.Replay.Count != 2 || st.Revision != 15 {
		return errLiveLab
	}
	for i := 0; i < int(j.profile.OwnerCount); i++ {
		row := st.Owners[i]
		if row.HistoryMeta[0].Generation != 3 || row.History[1] != (compactV3Slot{}) || row.LatestMeta.Generation != 4 || row.Pending != (compactV3Slot{}) {
			return errLiveLab
		}
	}
	// These are genuine retired pending/accepted references from actual
	// source-signed transitions. Deny reuse for every owner before invoking
	// any signer; the same independently pinned checkpoint must survive.
	records, _, e := (compactV3ReplayStore{j.store.CheckpointDir}).read(j.profile, st.Replay)
	if e != nil || len(records) != 2 {
		return errLiveLab
	}
	called := false
	for _, record := range records {
		for _, ref := range [][32]byte{record.Pending, record.Accepted} {
			for _, owner := range ids {
				got, changed, e := j.store.reserve(ctx, j.profile, j.pin, g, func(context.Context, compactV3AnchorRequest) ([]byte, error) { called = true; return nil, errLiveLab }, owner, compactV3Pending, ref)
				if e == nil || changed || got != ([32]byte{}) || called {
					return errLiveLab
				}
			}
		}
	}
	if again, e := j.store.read(j.profile, j.pin); e != nil || again != st {
		return errLiveLab
	}
	return h.Verify(ctx, RoadmapCompactV3RecoveryContext{Profile: j.profile, CheckpointDir: j.store.CheckpointDir, AnchorDir: j.store.AnchorDir, Expected: j.pin}, st)
}

// Verifies a source-role candidate anchor against an independently expected
// predecessor and the exact gateway-signed prospective checkpoint.
func VerifyRoadmapCompactV3PreparedAnchor(p RoadmapCompactV3Profile, r RoadmapCompactV3AnchorRequest, prior [32]byte, priorRev uint64, raw []byte) (RoadmapCompactV3Reservations, [32]byte, error) {
	var zero RoadmapCompactV3Reservations
	st, e := VerifyRoadmapCompactV3AnchorRequest(p, r, prior, priorRev)
	if e != nil {
		return zero, [32]byte{}, e
	}
	a, e := compactV3Decode[compactV3Anchor]("anchor", raw, p.Anchor)
	if e != nil || a != r.Anchor {
		return zero, [32]byte{}, errLiveLab
	}
	return st, sha256.Sum256(raw), nil
}

// Public-only evidence of the exact retired record in the new signed replay
// commitment, not an authorization or an inference of the current pin.
func VerifyRoadmapCompactV3PublishedRetirement(r RoadmapCompactV3RecoveryContext, proof RoadmapCompactV3RetirementProof) error {
	b := proof.Body
	st, e := ReadRoadmapCompactV3Promotion(r)
	if e != nil || st.Profile != b.Profile || st.Revision != b.GatewayRevision+1 || st.RetirementSourceFloor != b.SourceRevision || st.RetirementClockFloor != b.Clock || st.Replay.Count == 0 {
		return errLiveLab
	}
	msg, e := RoadmapCompactV3RetirementSigningBytes(b)
	if e != nil || !ed25519.Verify(r.Profile.Source[:], msg, proof.Signature[:]) {
		return errLiveLab
	}
	d, e := compactV3DispositionDigest(proof)
	if e != nil {
		return e
	}
	records, _, e := (compactV3ReplayStore{r.CheckpointDir}).read(r.Profile, st.Replay)
	if e != nil || len(records) == 0 {
		return errLiveLab
	}
	want := compactV3ReplayRecord{Owner: b.Owner, Accepted: b.Retired, Pending: b.Pending, Prior: b.Prior, Successor: b.Successor, Disposition: d, Request: b.RetiredRequest, Generation: b.RetiredGeneration, RetiredRevision: b.RetiredRevision, PruneRevision: st.Revision}
	if records[len(records)-1] != want {
		return errLiveLab
	}
	return nil
}
