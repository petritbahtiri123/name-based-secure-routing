//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func compactReplayTestHash(i uint64, domain byte) [32]byte {
	return sha256.Sum256(binary.BigEndian.AppendUint64([]byte{domain}, i))
}
func compactReplayTestRecord(p compactRetentionProfileV3, i, ordinal uint64, owner int, prior [32]byte) compactV3ReplayRecord {
	var req [16]byte
	binary.BigEndian.PutUint64(req[8:], i+1)
	return compactV3ReplayRecord{Owner: p.Owners[owner], Accepted: compactReplayTestHash(i, 1), Pending: compactReplayTestHash(i, 2), Prior: prior, Successor: compactReplayTestHash(i, 3), Disposition: compactReplayTestHash(i, 4), Request: req, Generation: ordinal + 2, RetiredRevision: 2 + i*3, PruneRevision: 4 + i*3}
}
func TestCompactV3ReplayExactCodec(t *testing.T) {
	p := compactV3TestProfile()
	first := compactReplayTestRecord(p, 0, 0, 0, compactReplayTestHash(0, 5))
	second := compactReplayTestRecord(p, 1, 1, 0, first.Successor)
	other := compactReplayTestRecord(p, 2, 0, 1, compactReplayTestHash(2, 5))
	other.Request = first.Request // IDs scoped by owner
	rows := []compactV3ReplayRecord{first, second, other}
	raw, commit, e := compactV3ReplayEncode(p, rows)
	if e != nil || commit.Count != 3 || len(raw) != compactV3ReplayHeader+3*compactV3ReplayRecordBytes {
		t.Fatal("encode", e, len(raw))
	}
	got, index, e := compactV3ReplayDecode(p, commit, raw)
	if e != nil || len(got) != 3 || got[0] != first || got[1] != second || got[2] != other {
		t.Fatal("decode", e)
	}
	if !index.reference(first.Pending) || !index.reference(second.Accepted) || !index.request(first.Owner, first.Request) || index.request(p.Owners[2], first.Request) || !index.digest(first.Prior) || !index.digest(second.Successor) {
		t.Fatal("membership lost")
	}
	for _, mutate := range []func(*compactV3ReplayRecord){
		func(q *compactV3ReplayRecord) { q.Accepted = first.Pending },
		func(q *compactV3ReplayRecord) { q.Pending = first.Accepted },
		func(q *compactV3ReplayRecord) {
			q.Request = first.Request
			q.Owner = first.Owner
			q.Prior = second.Successor
			q.Generation = 4
		},
		func(q *compactV3ReplayRecord) { q.Successor = first.Prior },
		func(q *compactV3ReplayRecord) { q.Prior = first.Successor },
		func(q *compactV3ReplayRecord) { q.PruneRevision = second.PruneRevision },
		func(q *compactV3ReplayRecord) { q.RetiredRevision = first.RetiredRevision },
		func(q *compactV3ReplayRecord) { q.Generation = 3 },
		func(q *compactV3ReplayRecord) { q.Disposition = first.Disposition },
	} {
		bad := other
		mutate(&bad)
		if _, _, e := compactV3ReplayEncode(p, []compactV3ReplayRecord{first, second, bad}); e == nil {
			t.Fatal("duplicate or invalid lineage accepted")
		}
	}
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	for _, v := range [][]byte{bad, raw[:len(raw)-1], append(bytes.Clone(raw), 0)} {
		if _, _, e = compactV3ReplayDecode(p, commit, v); e == nil {
			t.Fatal("tamper/partial accepted")
		}
	}
	wrong := commit
	wrong.Root[0] ^= 1
	if _, _, e = compactV3ReplayDecode(p, wrong, raw); e == nil {
		t.Fatal("wrong commitment")
	}
	wrong = commit
	wrong.Count--
	if _, _, e = compactV3ReplayDecode(p, wrong, raw); e == nil {
		t.Fatal("wrong count")
	}
	foreign := p
	foreign.Policy[0] ^= 1
	if _, _, e = compactV3ReplayDecode(foreign, commit, raw); e == nil {
		t.Fatal("foreign profile")
	}
	// Even a recomputed root must not admit structurally invalid rows.
	bad = bytes.Clone(raw)
	copy(bad[compactV3ReplayHeader+compactV3ReplayRecordBytes:compactV3ReplayHeader+2*compactV3ReplayRecordBytes], bad[compactV3ReplayHeader:compactV3ReplayHeader+compactV3ReplayRecordBytes])
	wrong = commit
	wrong.Root = compactV3ReplayRoot(bad)
	if _, _, e = compactV3ReplayDecode(p, wrong, bad); e == nil {
		t.Fatal("duplicate under recomputed root")
	}
}
func TestCompactV3ReplayBound(t *testing.T) {
	p := compactV3TestProfile()
	rows := make([]compactV3ReplayRecord, compactV3ReplayMaxRecords)
	prior := compactReplayTestHash(0, 5)
	for i := range rows {
		rows[i] = compactReplayTestRecord(p, uint64(i), uint64(i), 0, prior)
		prior = rows[i].Successor
	}
	raw, commit, e := compactV3ReplayEncode(p, rows)
	if e != nil || len(raw) != compactV3ReplayMaxBytes {
		t.Fatal("bound", len(raw), e)
	}
	_, i, e := compactV3ReplayDecode(p, commit, raw)
	if e != nil || !i.digest(rows[0].Prior) || !i.request(rows[len(rows)-1].Owner, rows[len(rows)-1].Request) {
		t.Fatal("max roundtrip", e)
	}
	if _, _, e = compactV3ReplayEncode(p, append(rows, rows[0])); e == nil {
		t.Fatal("overflow")
	}
	t.Logf("synthetic max records=%d bytes/slot=%d, two slots=%d; no elapsed endurance", len(rows), len(raw), 2*len(raw))
}
func TestCompactV3ReplayStageKeepsPinnedPrefix(t *testing.T) {
	p := compactV3TestProfile()
	d := ownedWirepeerTestDir(t)
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	s := compactV3ReplayStore{Dir: d}
	first := compactReplayTestRecord(p, 0, 0, 0, compactReplayTestHash(0, 5))
	second := compactReplayTestRecord(p, 1, 1, 0, first.Successor)
	third := compactReplayTestRecord(p, 2, 2, 0, second.Successor)
	var zero compactV3ReplayCommitment
	c1, e := s.stage(p, zero, first)
	if e != nil {
		t.Fatal(e)
	}
	if rows, _, e := s.read(p, zero); e != nil || len(rows) != 0 {
		t.Fatal("staging alters empty pin", e)
	}
	c2, e := s.stage(p, c1, second)
	if e != nil {
		t.Fatal(e)
	}
	if rows, _, e := s.read(p, c1); e != nil || len(rows) != 1 || rows[0] != first {
		t.Fatal("staging alters pinned prefix", e)
	}
	c3, e := s.stage(p, c2, third)
	if e != nil {
		t.Fatal(e)
	}
	if rows, _, e := s.read(p, c2); e != nil || len(rows) != 2 {
		t.Fatal("previous pin destroyed", e)
	}
	if _, _, e := s.read(p, c1); e == nil {
		t.Fatal("older overwritten slot accepted")
	}
	if _, e = s.stage(p, c2, first); e == nil {
		t.Fatal("retired duplicate staged")
	}
	// Corrupt newly staged inactive file: committed c2 unaffected,
	// c3 rejected. No head was advanced and no history can be removed.
	if e = os.WriteFile(filepath.Join(d, compactV3ReplaySlot(c3.Count)), []byte("partial"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.read(p, c3); e == nil {
		t.Fatal("partial stage accepted")
	}
	if rows, _, e := s.read(p, c2); e != nil || len(rows) != 2 {
		t.Fatal("previous pin unavailable", e)
	}
	if _, _, e = s.read(p, compactV3ReplayCommitment{Count: 1}); e == nil {
		t.Fatal("zero root accepted")
	}
}

func TestCompactV3ReplaySignedCheckpoint(t *testing.T) {
	p, s, g, a := compactV3StoreFixture(t)
	signer := compactV3TestAnchor(p, a)
	ctx := t.Context()
	pin, e := s.provision(ctx, p, g, signer)
	if e != nil {
		t.Fatal(e)
	}
	st, e := s.read(p, pin)
	if e != nil {
		t.Fatal(e)
	}
	prior := compactReplayTestHash(0, 5)
	var v compactV3VerifiedEvidence
	var first compactV3ReplayRecord
	for j := uint64(0); j < 3; j++ {
		r := compactReplayTestRecord(p, j, j, 0, prior)
		v = compactV3VerifiedEvidence{
			Profile: st.Profile, Owner: r.Owner, Prior: r.Prior, Successor: r.Successor, PendingRef: r.Pending, AcceptedRef: r.Accepted,
			Generation: r.Generation, GatewayRevision: j + 3, SourceRevision: j + 4, PriorDeadline: 100 + j*10, Deadline: 110 + j*10,
			Clock: RoadmapACPRetentionClockFloorV2{Sequence: j + 2, Lower: 90 + j*10, Upper: 91 + j*10}, Request: r.Request,
			Device: [32]byte{91}, ClientProof: [32]byte{92}, Binding: [32]byte{93}, Session: [16]byte{94}, Channel: [16]byte{95},
		}
		pin, _, e = s.reserve(ctx, p, pin, g, signer, v.Owner, compactV3Pending, v.PendingRef)
		if e != nil {
			t.Fatal(e)
		}
		st, e = s.read(p, pin)
		if e != nil {
			t.Fatal(e)
		}
		next, changed, e := compactV3PromoteVerified(p, st, v)
		if e != nil || !changed {
			t.Fatal("synthetic promotion", e)
		}
		if j == 0 {
			first = r
			first.RetiredRevision = next.Revision
		}
		e = s.withWriter(func() error {
			got, e := s.read(p, pin)
			if e != nil || got != st {
				return errLiveLab
			}
			pin, e = s.publish(ctx, p, pin, next, g, signer)
			return e
		})
		if e != nil {
			t.Fatal(e)
		}
		st = next
		prior = v.Successor
	}
	// Explicit synthetic retirement setup only: production/actual proof
	// transition is not implemented here. Prove binding and replay rejection.
	before := st
	beforePin := pin
	first.PruneRevision = st.Revision + 1
	var next compactV3Reservations
	e = s.withWriter(func() error {
		current, e := s.read(p, beforePin)
		if e != nil || current != before {
			return errLiveLab
		}
		c, e := (compactV3ReplayStore{s.CheckpointDir}).stage(p, before.Replay, first)
		if e != nil {
			return e
		}
		next = before
		next.Replay = c
		next.RetirementSourceFloor = before.SourceFloor
		next.RetirementClockFloor = RoadmapACPRetentionClockFloorV2{Sequence: before.ClockFloor.Sequence + 1, Lower: before.ClockFloor.Lower + 1, Upper: before.ClockFloor.Upper + 1}
		next.Revision++
		next.Owners[0].History[0] = next.Owners[0].History[1]
		next.Owners[0].HistoryMeta[0] = next.Owners[0].HistoryMeta[1]
		next.Owners[0].History[1] = compactV3Slot{}
		next.Owners[0].HistoryMeta[1] = compactV3HistoryMeta{}
		refuse := func(context.Context, compactV3AnchorRequest) ([]byte, error) { return nil, errLiveLab }
		if _, e = s.publish(ctx, p, beforePin, next, g, refuse); e == nil {
			return errLiveLab
		}
		if got, e := s.read(p, beforePin); e != nil || got != before {
			return errLiveLab
		}
		pin, e = s.publish(ctx, p, beforePin, next, g, signer)
		return e
	})
	if e != nil {
		t.Fatal("checkpoint publication", e)
	}
	if got, e := s.read(p, pin); e != nil || got != next {
		t.Fatal("fresh signed read", e)
	}
	if _, e = s.read(p, beforePin); e == nil {
		t.Fatal("stale pin")
	}
	for _, ref := range [][32]byte{first.Pending, first.Accepted} {
		for _, owner := range p.Owners[:p.OwnerCount] {
			if got, changed, e := s.reserve(ctx, p, pin, g, signer, owner, compactV3Pending, ref); e == nil || changed || got != ([32]byte{}) {
				t.Fatal("retired reference accepted")
			}
		}
	}
	if _, _, e = compactV3Reserve(p, next, p.Owners[0], compactV3Pending, [32]byte{123}); e == nil {
		t.Fatal("no replay ledger accepted")
	}
	// Competing writers must recheck the same independently pinned head
	// under the enclosing writer lock even after replay data is present.
	type outcome struct {
		pin     [32]byte
		changed bool
		err     error
	}
	results := make(chan outcome, 2)
	oldPin := pin
	for _, ref := range [][32]byte{{124}, {125}} {
		go func(ref [32]byte) {
			got, changed, e := s.reserve(ctx, p, oldPin, g, signer, p.Owners[1], compactV3Pending, ref)
			results <- outcome{got, changed, e}
		}(ref)
	}
	winners := 0
	for j := 0; j < 2; j++ {
		r := <-results
		if r.err == nil && r.changed {
			pin = r.pin
			winners++
		}
	}
	if winners != 1 {
		t.Fatal("post-retirement CAS winners", winners)
	}
	if got, e := s.read(p, pin); e != nil || got.Owners[0] != next.Owners[0] || got.Replay != next.Replay {
		t.Fatal("sibling CAS altered retired owner", e)
	}

	r := compactReplayTestRecord(p, 3, 3, 0, v.Successor)
	v.Prior, v.Successor, v.PendingRef, v.AcceptedRef = r.Prior, r.Successor, r.Pending, r.Accepted
	v.Generation++
	v.GatewayRevision++
	v.SourceRevision++
	v.PriorDeadline = v.Deadline
	v.Deadline += 10
	v.Clock.Sequence += 2
	v.Clock.Lower += 10
	v.Clock.Upper += 10
	v.Request = r.Request
	pin, _, e = s.reserve(ctx, p, pin, g, signer, v.Owner, compactV3Pending, v.PendingRef)
	if e != nil {
		t.Fatal(e)
	}
	st, e = s.read(p, pin)
	if e != nil {
		t.Fatal(e)
	}
	rows, _, e := (compactV3ReplayStore{s.CheckpointDir}).read(p, st.Replay)
	if e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*compactV3VerifiedEvidence){
		func(q *compactV3VerifiedEvidence) { q.Request = first.Request },
		func(q *compactV3VerifiedEvidence) { q.Successor = first.Prior },
		func(q *compactV3VerifiedEvidence) { q.Successor = first.Successor },
		func(q *compactV3VerifiedEvidence) { q.AcceptedRef = first.Accepted },
		func(q *compactV3VerifiedEvidence) { q.Clock = st.RetirementClockFloor },
		func(q *compactV3VerifiedEvidence) { q.SourceRevision = st.RetirementSourceFloor },
	} {
		bad := v
		mutate(&bad)
		if got, changed, e := compactV3PromoteWithReplay(p, st, bad, rows); e == nil || changed || got != st {
			t.Fatal("retired artifact replay accepted")
		}
	}
	if _, _, e = compactV3PromoteVerified(p, st, v); e == nil {
		t.Fatal("missing ledger accepted")
	}
	if got, changed, e := compactV3PromoteWithReplay(p, st, v, rows); e != nil || !changed || got.Owners[0].Lineage.Generation != 5 || got.Replay != st.Replay {
		t.Fatal("fourth synthetic transition", e)
	}
	// Missing/tampered active ledger fails closed before signing any update.
	active := filepath.Join(s.CheckpointDir, compactV3ReplaySlot(st.Replay.Count))
	raw, e := os.ReadFile(active)
	if e != nil {
		t.Fatal(e)
	}
	raw[len(raw)-1] ^= 1
	if e = os.WriteFile(active, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.read(p, pin); e == nil {
		t.Fatal("tampered signed ledger accepted")
	}
	called := false
	provider := func(context.Context, compactV3AnchorRequest) ([]byte, error) { called = true; return nil, errLiveLab }
	if _, _, e = s.reserve(ctx, p, pin, g, provider, p.Owners[1], compactV3Pending, [32]byte{123}); e == nil || called {
		t.Fatal("signer invoked for tampered ledger")
	}
}
