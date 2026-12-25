//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"time"
)

func compactV3Meta(v compactV3VerifiedEvidence) compactV3HistoryMeta {
	return compactV3HistoryMeta{v.PendingRef, v.Prior, v.Successor, v.Request, v.Generation, v.PriorDeadline, v.Deadline, v.SourceRevision, v.GatewayRevision, v.Clock}
}
func compactV3LineageFor(v compactV3VerifiedEvidence) compactV3Lineage {
	return compactV3Lineage{v.Successor, v.Prior, v.Device, v.ClientProof, v.Binding, v.Request, v.Session, v.Channel, v.Generation, v.Deadline, v.PriorDeadline}
}
func compactV3ClockMonotone(prev, next RoadmapACPRetentionClockFloorV2) bool {
	return next.Sequence > prev.Sequence && next.Lower > 0 && next.Upper >= next.Lower && next.Upper-next.Lower <= 2 && next.Upper <= roadmapRetentionV2MaxUnix && next.Lower >= prev.Lower && next.Upper >= prev.Upper
}
func validCompactV3HistoryMeta(m compactV3HistoryMeta) bool {
	z := [32]byte{}
	return m.Pending != z && m.Prior != z && m.Successor != z && m.Prior != m.Successor && m.Request != ([16]byte{}) &&
		m.Generation >= 2 && m.PriorDeadline > 0 && m.Deadline > m.PriorDeadline && m.Deadline <= roadmapRetentionV2MaxUnix &&
		m.SourceRevision > 0 && m.GatewayRevision > 0 && compactV3ClockMonotone(RoadmapACPRetentionClockFloorV2{}, m.Clock) && m.Clock.Upper < m.PriorDeadline
}
func validCompactV3Lineage(l compactV3Lineage, m compactV3HistoryMeta) bool {
	z := [32]byte{}
	n := [16]byte{}
	return l.Current == m.Successor && l.Prior == m.Prior && l.Generation == m.Generation && l.Deadline == m.Deadline && l.PriorDeadline == m.PriorDeadline && l.Request == m.Request &&
		l.Device != z && l.ClientProof != z && l.Binding != z && l.Session != n && l.Channel != n
}
func validCompactV3TypedState(s compactV3Reservations) bool {
	refs := map[[32]byte]bool{}
	source := map[uint64]bool{}
	gateway := map[uint64]bool{}
	clocks := map[uint64]bool{}
	var latest compactV3HistoryMeta
	for _, row := range s.Owners {
		for _, slot := range [...]compactV3Slot{row.History[0], row.History[1], row.Latest, row.Pending, row.Terminal} {
			if slot.Reference != ([32]byte{}) {
				refs[slot.Reference] = true
			}
		}
	}
	for _, row := range s.Owners {
		var last compactV3HistoryMeta
		if row.Latest == (compactV3Slot{}) {
			if row.LatestMeta != (compactV3HistoryMeta{}) || row.HistoryMeta != ([2]compactV3HistoryMeta{}) || row.Lineage != (compactV3Lineage{}) {
				return false
			}
			continue // generic reservation-only history, never typed evidence
		}
		seenRequests := map[[16]byte]bool{}
		seenDigests := map[[32]byte]bool{}
		slots := [...]compactV3Slot{row.History[0], row.History[1], row.Latest}
		for i, m := range [...]compactV3HistoryMeta{row.HistoryMeta[0], row.HistoryMeta[1], row.LatestMeta} {
			if slots[i] == (compactV3Slot{}) {
				if m != (compactV3HistoryMeta{}) {
					return false
				}
				continue
			}
			if !validCompactV3HistoryMeta(m) || refs[m.Pending] || source[m.SourceRevision] || gateway[m.GatewayRevision] || clocks[m.Clock.Sequence] || seenRequests[m.Request] || seenDigests[m.Successor] ||
				m.SourceRevision > s.SourceFloor || m.GatewayRevision > s.GatewayFloor || m.Clock.Sequence > s.ClockFloor.Sequence || m.Clock.Lower > s.ClockFloor.Lower || m.Clock.Upper > s.ClockFloor.Upper {
				return false
			}
			if last != (compactV3HistoryMeta{}) && (last.Successor != m.Prior || last.Generation+1 != m.Generation || last.Deadline != m.PriorDeadline || m.SourceRevision <= last.SourceRevision || m.GatewayRevision <= last.GatewayRevision || !compactV3ClockMonotone(last.Clock, m.Clock)) {
				return false
			}
			seenRequests[m.Request], seenDigests[m.Prior], seenDigests[m.Successor] = true, true, true
			refs[m.Pending], source[m.SourceRevision], gateway[m.GatewayRevision], clocks[m.Clock.Sequence] = true, true, true, true
			if m.SourceRevision > latest.SourceRevision {
				latest = m
			}
			last = m
		}
		if last == (compactV3HistoryMeta{}) {
			if row.Lineage != (compactV3Lineage{}) {
				return false
			}
		} else if !validCompactV3Lineage(row.Lineage, last) {
			return false
		}
	}
	// Full uncompacted history in this step: exact latest global floors,
	// not an untrusted claim from a caller. Pruning will need signed proof.
	return latest.SourceRevision == s.SourceFloor && latest.GatewayRevision == s.GatewayFloor && latest.Clock == s.ClockFloor
}

// Internal transition only. The durable publisher below MUST obtain v
// by cryptographic verification, not accept a caller-provided typed value.
func compactV3PromoteVerified(p compactRetentionProfileV3, s compactV3Reservations, v compactV3VerifiedEvidence) (compactV3Reservations, bool, error) {
	return compactV3PromoteWithReplay(p, s, v, nil)
}
func compactV3PromoteWithReplay(p compactRetentionProfileV3, s compactV3Reservations, v compactV3VerifiedEvidence, records []compactV3ReplayRecord) (compactV3Reservations, bool, error) {
	indexed, e := compactV3ReplayForState(p, s, records)
	if e != nil || indexed.reference(v.PendingRef) || indexed.reference(v.AcceptedRef) || indexed.request(v.Owner, v.Request) || indexed.digest(v.Successor) || indexed.digest(v.Prior) {
		return s, false, errLiveLab
	}

	m, l := compactV3Meta(v), compactV3LineageFor(v)
	if !validCompactV3Reservations(p, s) || v.Profile != s.Profile || v.AcceptedRef == ([32]byte{}) || !compactV3OwnerKnown(p, v.Owner) || !validCompactV3HistoryMeta(m) || !validCompactV3Lineage(l, m) {
		return s, false, errLiveLab
	}
	idx := -1
	for i, row := range s.Owners {
		if row.Owner == v.Owner {
			idx = i
			break
		}
	}
	if idx < 0 {
		return s, false, errLiveLab
	}
	row := s.Owners[idx]
	if row.Terminal != (compactV3Slot{}) {
		return s, false, errLiveLab
	}
	// Retry only the latest exact committed reference for that owner; never
	// interpret a previous receipt as a new permission or write again.
	if row.Pending == (compactV3Slot{}) && row.Latest.Reference == v.AcceptedRef && row.LatestMeta == m && row.Lineage == l {
		return s, false, nil
	}
	if row.Pending.Reference != v.PendingRef || v.SourceRevision <= max(s.SourceFloor, s.RetirementSourceFloor) || v.GatewayRevision <= s.GatewayFloor || !compactV3ClockMonotone(compactV3EffectiveClock(s), v.Clock) {
		return s, false, errLiveLab
	}
	if row.Lineage == (compactV3Lineage{}) {
		if v.Generation != 2 {
			return s, false, errLiveLab
		}
	} else {
		old := row.Lineage
		if old.Current != v.Prior || old.Generation == compactV3MaxRevision || old.Generation+1 != v.Generation || old.Deadline != v.PriorDeadline || old.Device != v.Device || old.ClientProof != v.ClientProof || old.Binding != v.Binding || old.Session != v.Session || old.Channel != v.Channel || old.Request == v.Request {
			return s, false, errLiveLab
		}
	}
	slot := -1
	for i, h := range row.History {
		if h == (compactV3Slot{}) {
			slot = i
			break
		}
		if row.HistoryMeta[i] == (compactV3HistoryMeta{}) {
			return s, false, errLiveLab
		}
	}
	next, ok := compactRevisionAdvance(s.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, false)
	if (row.Latest != (compactV3Slot{}) && slot < 0) || !ok {
		return s, false, errLiveLab
	}
	out := s
	out.Revision = next
	out.SourceFloor, out.GatewayFloor, out.ClockFloor = v.SourceRevision, v.GatewayRevision, v.Clock
	if row.Latest != (compactV3Slot{}) {
		out.Owners[idx].History[slot], out.Owners[idx].HistoryMeta[slot] = row.Latest, row.LatestMeta
	}
	out.Owners[idx].Latest, out.Owners[idx].LatestMeta = compactV3Slot{v.AcceptedRef, next}, m
	out.Owners[idx].Lineage = l
	out.Owners[idx].Pending = compactV3Slot{}
	if !validCompactV3Reservations(p, out) {
		return s, false, errLiveLab
	}
	return out, true, nil
}

// Durable promotion is intentionally a reservation/audit state only, not
// gate activation. Verify genuine current legacy gateway proof and reference
// under the independently expected state, then publish signed V3 state.
// No anchor private key is accepted by this publisher.
func (s compactV3Store) promote(ctx context.Context, p compactRetentionProfileV3, expected [32]byte, g ed25519.PrivateKey, provider compactV3AnchorProvider, x compactV3ExpectedEvidence, ack RoadmapACPCommitOutcome, readback []byte) ([32]byte, bool, error) {
	if ctx == nil || ctx.Err() != nil || provider == nil || !compactV3GatewayKey(p, g) || x.PriorDeadline <= 0 {
		return [32]byte{}, false, errLiveLab
	}
	deadline, cancel := context.WithDeadline(ctx, time.Unix(x.PriorDeadline, 0))
	defer cancel()
	var pin [32]byte
	var changed bool
	e := s.withWriter(func() error {
		st, e := s.read(p, expected)
		if e != nil || deadline.Err() != nil {
			return errLiveLab
		}
		v, e := compactV3VerifyEvidence(p, x, ack, readback)
		if e != nil || deadline.Err() != nil {
			return errLiveLab
		}
		records, _, e := (compactV3ReplayStore{s.CheckpointDir}).read(p, st.Replay)
		if e != nil {
			return e
		}
		next, advance, e := compactV3PromoteWithReplay(p, st, v, records)
		if e != nil {
			return e
		}
		if !advance {
			pin = expected
			return nil
		}
		if x.PreviousSource != st.SourceFloor || x.PreviousGateway != st.GatewayFloor || x.PreviousClock != st.ClockFloor {
			return errLiveLab
		}
		pin, e = s.publish(deadline, p, expected, next, g, provider)
		changed = e == nil
		return e
	})
	if e != nil || deadline.Err() != nil {
		return [32]byte{}, false, errLiveLab
	}
	return pin, changed, nil
}

// Joined lab evidence publisher. Its pin is retained separately from disk;
// independent source role signs only checkpoint/anchor requests and never
// provides its private key. This does not change actual V2 traffic authority.
var errCompactV3ExpectedPromotionFault = errors.New("isolated V3 promotion provider rejected verified checkpoint")

type compactV3JoinedDurable struct {
	faultOwner          [32]byte
	faultObserved       bool
	admissionFaultOwner [32]byte
	admissionFault      *compactV3AdmissionCandidate
	quarantined         bool
	confirm             func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error
	recover             func(context.Context, RoadmapCompactV3RecoveryContext) ([32]byte, error)
	mu                  sync.Mutex
	store               compactV3Store
	profile             compactRetentionProfileV3
	pin                 [32]byte
	provider            func(context.Context, RoadmapCompactV3Profile, RoadmapCompactV3AnchorRequest) ([]byte, error)
}

// Called after durable checkpoint/anchor/replay readback and after the
// journal writer lock has been released. Only the sidecar mutex is held.
func (j *compactV3JoinedDurable) confirmPublished(ctx context.Context, p compactRetentionProfileV3, prior, candidate [32]byte) error {
	if j.quarantined {
		return errLiveLab
	}
	if j.confirm == nil {
		return nil
	} // previous lab profile unchanged
	old := RoadmapCompactV3RecoveryContext{Profile: p, CheckpointDir: j.store.CheckpointDir, AnchorDir: j.store.AnchorDir, Expected: prior}
	next := old
	next.Expected = candidate
	st, e := ReadRoadmapCompactV3Promotion(next)
	if e != nil || candidate == prior || ctx.Err() != nil {
		j.quarantined = true
		return errLiveLab
	}
	bounded, cancel := context.WithTimeout(ctx, acpRetentionProofBudgetV2)
	defer cancel()
	if e = j.confirm(bounded, old, next, st); e != nil || bounded.Err() != nil {
		j.quarantined = true
		// An explicitly commissioned recovery role may resolve only the
		// independently held exact pending candidate after the old pin fails.
		if j.recover == nil || ctx.Err() != nil {
			return errLiveLab
		}
		if _, e = ReadRoadmapCompactV3Promotion(old); e == nil {
			return errLiveLab
		}
		recovery, cancelRecovery := context.WithTimeout(ctx, acpRetentionProofBudgetV2)
		defer cancelRecovery()
		pin, e := j.recover(recovery, old)
		if e != nil || recovery.Err() != nil || pin != candidate {
			return errLiveLab
		}
		if got, e := ReadRoadmapCompactV3Promotion(next); e != nil || got != st {
			return errLiveLab
		}
		j.quarantined = false
	}
	// A callback cannot replace the just verified publication.
	if got, e := ReadRoadmapCompactV3Promotion(next); e != nil || got != st {
		j.quarantined = true
		return errLiveLab
	}
	return nil
}

func (j *compactV3JoinedDurable) commit(ctx context.Context, p compactRetentionProfileV3, g ed25519.PrivateKey, x compactV3ExpectedEvidence, ack RoadmapACPCommitOutcome, raw []byte, v compactV3VerifiedEvidence) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.quarantined {
		return errLiveLab
	}
	signer := func(ctx context.Context, r compactV3AnchorRequest) ([]byte, error) { return j.provider(ctx, p, r) }
	if j.pin == ([32]byte{}) {
		initial, e := j.store.provision(ctx, p, g, signer)
		if e != nil {
			if j.confirm != nil {
				j.quarantined = true
			}
			return fmt.Errorf("compact provision: %w", e)
		}
		if e = j.confirmPublished(ctx, p, [32]byte{}, initial); e != nil {
			return e
		}
		j.pin, j.profile = initial, p
	} else if j.profile != p {
		return errLiveLab
	}
	previous, e := j.store.read(p, j.pin)
	if e != nil {
		return e
	}
	pending, changed, e := j.store.reserve(ctx, p, j.pin, g, signer, v.Owner, compactV3Pending, v.PendingRef)
	if e != nil || !changed {
		if j.confirm != nil {
			j.quarantined = true
		}
		return fmt.Errorf("compact pending reservation: %w", errLiveLab)
	}
	if e = j.confirmPublished(ctx, p, j.pin, pending); e != nil {
		return e
	}
	// Independently confirmed pending reservation is now the current sidecar head.
	if j.confirm != nil {
		j.pin = pending
	}
	if j.admissionFaultOwner == v.Owner {
		if j.confirm == nil || j.admissionFault != nil {
			return errLiveLab
		}
		stale, e := j.store.read(p, pending)
		if e != nil {
			return e
		}
		// This is a genuine source-confirmed reservation checkpoint, not
		// a fabricated state or a corrupted provider signature.
		j.admissionFault = &compactV3AdmissionCandidate{Profile: stale.Profile, Pin: pending, State: stale, Evidence: v}
	}
	// Genuine pending reservation must survive a bad source ACK or wrong
	// durable previous floor, without write or anchor signer invocation.
	bad := ack
	bad.Signature[0] ^= 1
	if pin, changed, e := j.store.promote(ctx, p, pending, g, signer, x, bad, raw); e == nil || changed || pin != ([32]byte{}) {
		return errLiveLab
	}
	if x.PreviousSource != 0 {
		wrong := x
		wrong.PreviousSource = 0
		if pin, changed, e := j.store.promote(ctx, p, pending, g, signer, wrong, ack, raw); e == nil || changed || pin != ([32]byte{}) {
			return errLiveLab
		}
	}
	beforeCP, err := readCompactV3Bytes(j.store.CheckpointDir)
	if err != nil {
		return err
	}
	beforeHead, err := readCompactV3Bytes(j.store.AnchorDir)
	if err != nil {
		return err
	}
	providerSeen := false
	promotionSigner := func(c context.Context, r compactV3AnchorRequest) ([]byte, error) {
		providerSeen = true
		return signer(c, r)
	}
	promoted, changed, e := j.store.promote(ctx, p, pending, g, promotionSigner, x, ack, raw)
	if j.faultOwner == v.Owner {
		if e == nil || changed || promoted != ([32]byte{}) || !providerSeen || j.faultObserved {
			return fmt.Errorf("V3 actual promotion fault not observed: %w", errLiveLab)
		}
		afterCP, err := readCompactV3Bytes(j.store.CheckpointDir)
		afterHead, f := readCompactV3Bytes(j.store.AnchorDir)
		if err != nil || f != nil || !bytes.Equal(beforeCP, afterCP) || !bytes.Equal(beforeHead, afterHead) {
			return errLiveLab
		}
		preserved, err := j.store.read(p, pending)
		if err != nil || preserved.SourceFloor != previous.SourceFloor || preserved.GatewayFloor != previous.GatewayFloor || preserved.ClockFloor != previous.ClockFloor {
			return errLiveLab
		}
		seen := false
		for i, row := range preserved.Owners {
			if row.Owner == v.Owner {
				if row.Pending.Reference != v.PendingRef || row.Lineage != previous.Owners[i].Lineage || row.History != previous.Owners[i].History || row.HistoryMeta != previous.Owners[i].HistoryMeta || row.Latest != previous.Owners[i].Latest || row.LatestMeta != previous.Owners[i].LatestMeta {
					return errLiveLab
				}
				seen = true
			} else if row != previous.Owners[i] {
				return errLiveLab
			}
		}
		if !seen {
			return errLiveLab
		}
		j.pin = pending
		j.faultObserved = true
		return errCompactV3ExpectedPromotionFault
	}
	if e != nil || !changed {
		if j.confirm != nil {
			j.quarantined = true
		}
		return fmt.Errorf("compact typed promotion: %w", errLiveLab)
	}
	if e = j.confirmPublished(ctx, p, pending, promoted); e != nil {
		return e
	}
	got, e := j.store.read(p, promoted)
	if e != nil || got.Revision != previous.Revision+2 {
		return errLiveLab
	}
	for i, row := range got.Owners {
		if row.Owner == v.Owner {
			if row.Pending != (compactV3Slot{}) || row.Latest.Reference != v.AcceptedRef || row.LatestMeta != compactV3Meta(v) || row.Lineage != compactV3LineageFor(v) {
				return errLiveLab
			}
		} else if row != previous.Owners[i] {
			return errLiveLab
		}
	}
	before, e := readCompactV3Bytes(j.store.CheckpointDir)
	if e != nil {
		return e
	}
	ref, changed, e := j.store.promote(ctx, p, promoted, g, signer, x, ack, raw)
	if e != nil || changed || ref != promoted {
		return fmt.Errorf("compact exact retry: %w", errLiveLab)
	}
	after, e := readCompactV3Bytes(j.store.CheckpointDir)
	if e != nil || !bytes.Equal(before, after) {
		return errLiveLab
	}
	if _, e = j.store.read(p, pending); e == nil {
		return errLiveLab
	}
	j.pin = promoted
	return nil
}
func (j *compactV3JoinedDurable) complete(ctx context.Context, count, rounds, retirements int, verify func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error) error {
	j.mu.Lock()
	if j.quarantined {
		j.mu.Unlock()
		return errLiveLab
	}
	recovery := RoadmapCompactV3RecoveryContext{Profile: j.profile, CheckpointDir: j.store.CheckpointDir, AnchorDir: j.store.AnchorDir, Expected: j.pin}
	j.mu.Unlock()
	st, e := ReadRoadmapCompactV3Promotion(recovery)
	expectedRev := 1 + 2*uint64(count*rounds) + uint64(retirements)
	if j.faultOwner != ([32]byte{}) {
		if !j.faultObserved {
			return errLiveLab
		}
		expectedRev--
	}
	if e != nil || st.Revision != expectedRev || st.Replay.Count != uint32(retirements) || int(recovery.Profile.OwnerCount) != count || st.SourceFloor == 0 || st.GatewayFloor == 0 || st.ClockFloor.Sequence == 0 || verify == nil {
		return errLiveLab
	}
	for i := 0; i < count; i++ {
		if st.Owners[i].Owner == j.faultOwner {
			if st.Owners[i].Lineage != (compactV3Lineage{}) || st.Owners[i].Pending == (compactV3Slot{}) || st.Owners[i].History[0] != (compactV3Slot{}) || st.Owners[i].Latest != (compactV3Slot{}) {
				return errLiveLab
			}
			continue
		}
		if st.Owners[i].Lineage.Generation != uint64(rounds+1) || st.Owners[i].Pending != (compactV3Slot{}) {
			return errLiveLab
		}
	}
	return verify(ctx, recovery, st)
}

// Exact immutable admission evidence produced only after the actual durable
// promotion and independent source confirmation. No mutation locks held.
func (j *compactV3JoinedDurable) admissionCandidate(p compactRetentionProfileV3, v compactV3VerifiedEvidence) (*compactV3AdmissionCandidate, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.quarantined || j.confirm == nil || j.profile != p {
		return nil, errLiveLab
	}
	st, e := j.store.read(p, j.pin)
	if e != nil {
		return nil, e
	}
	for _, row := range st.Owners {
		if row.Owner == v.Owner && row.Latest.Reference == v.AcceptedRef && row.LatestMeta == compactV3Meta(v) && row.Lineage == compactV3LineageFor(v) && row.Pending == (compactV3Slot{}) && row.Terminal == (compactV3Slot{}) {
			if j.admissionFaultOwner == v.Owner && j.admissionFault != nil {
				stale := *j.admissionFault
				// explicit negative test delivery only
				return &stale, nil
			}
			return &compactV3AdmissionCandidate{Profile: st.Profile, Pin: j.pin, State: st, Evidence: v}, nil
		}
	}
	return nil, errLiveLab
}
