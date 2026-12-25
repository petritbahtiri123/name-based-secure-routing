//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"encoding/json"
	"math"
	"testing"
)

func compactV3TestProfile() compactRetentionProfileV3 {
	return compactRetentionProfileV3{Version: "compact-retention-v3", Installation: [16]byte{1}, Scope: [32]byte{2}, GatewayScope: [32]byte{20}, SourceOperator: "source", SourceProfile: "desktop", Service: "service.example", Policy: [32]byte{3}, Operator: [32]byte{4}, Gateway: [32]byte{5}, Issuer: [32]byte{6}, Source: [32]byte{7}, Anchor: [32]byte{8}, Clock: [32]byte{9}, OwnerCount: 4, Owners: [4][32]byte{{10}, {11}, {12}, {13}}}
}

func TestCompactV3ProfileIsolation(t *testing.T) {
	p := compactV3TestProfile()
	id, e := compactV3ProfileID(p)
	if e != nil || id == ([32]byte{}) || splitMultiMaxRevisions != 256 {
		t.Fatal("profile or legacy cap", e)
	}
	for _, mutate := range []func(*compactRetentionProfileV3){
		func(q *compactRetentionProfileV3) { q.Version = "legacy" },
		func(q *compactRetentionProfileV3) { q.OwnerCount = 5 },
		func(q *compactRetentionProfileV3) { q.Owners[1] = q.Owners[0] },
		func(q *compactRetentionProfileV3) { q.Owners[0], q.Owners[1] = q.Owners[1], q.Owners[0] },
		func(q *compactRetentionProfileV3) { q.Anchor = q.Source },
		func(q *compactRetentionProfileV3) { q.Scope = [32]byte{} },
		func(q *compactRetentionProfileV3) { q.OwnerCount = 3 },
	} {
		q := p
		mutate(&q)
		if _, e := compactV3ProfileID(q); e == nil {
			t.Fatal("bad config accepted")
		}
	}
	q := p
	q.Policy[0] ^= 0xff
	changed, e := compactV3ProfileID(q)
	if e != nil || id == changed {
		t.Fatal("policy not bound")
	}
	st, e := newCompactV3Reservations(p)
	if e != nil || !validCompactV3Reservations(p, st) || validCompactV3Reservations(q, st) {
		t.Fatal("state cross-profile", e)
	}
	q = p
	q.OwnerCount = 2
	q.Owners[2] = [32]byte{}
	q.Owners[3] = [32]byte{}
	if _, e = newCompactV3Reservations(q); e != nil {
		t.Fatal("two-owner profile rejected", e)
	}
}

func TestCompactV3RevisionAndTerminalReserve(t *testing.T) {
	p := compactV3TestProfile()
	st, e := newCompactV3Reservations(p)
	if e != nil {
		t.Fatal(e)
	}
	// Mathematical boundary over the approved logical qualification limit.
	// This is NOT elapsed authorization traffic.
	var rev = st.Revision
	for rev < compactV3MaxRevision-compactV3TerminalRevisionReserve {
		next, ok := compactRevisionAdvance(rev, compactV3MaxRevision, compactV3TerminalRevisionReserve, false)
		if !ok || next != rev+1 {
			t.Fatal("ordinary monotonic revision", rev)
		}
		rev = next
	}
	if _, ok := compactRevisionAdvance(rev, compactV3MaxRevision, compactV3TerminalRevisionReserve, false); ok {
		t.Fatal("terminal reserve consumed")
	}
	if _, ok := compactRevisionAdvance(math.MaxUint64, math.MaxUint64, 0, true); ok {
		t.Fatal("overflow")
	}
	if _, ok := compactRevisionAdvance(1, 10, 11, true); ok {
		t.Fatal("bad reserve")
	}
	// Fill normal history and pending slots for all owners.
	for i := 0; i < int(p.OwnerCount); i++ {
		owner := p.Owners[i]
		for j := byte(1); j <= 2; j++ {
			next, _, e := compactV3Reserve(p, st, owner, compactV3History, [32]byte{byte(i + 1), j})
			if e != nil {
				t.Fatal(e)
			}
			st = next
		}
		next, _, e := compactV3Reserve(p, st, owner, compactV3Pending, [32]byte{byte(i + 1), 3})
		if e != nil {
			t.Fatal(e)
		}
		st = next
	}
	before := st
	if _, _, e = compactV3Reserve(p, st, p.Owners[0], compactV3History, [32]byte{88}); e == nil {
		t.Fatal("overfull history")
	}
	if _, _, e = compactV3Reserve(p, st, p.Owners[0], compactV3Pending, [32]byte{89}); e == nil {
		t.Fatal("overfull pending")
	}
	if _, _, e = compactV3Reserve(p, st, p.Owners[1], compactV3Terminal, [32]byte{1, 1}); e == nil {
		t.Fatal("cross-owner reused reference")
	}
	if st != before {
		t.Fatal("failure mutated state")
	}
	st.Revision = rev // deliberate boundary fixture; no bypass in actual publisher
	before = st
	for i := 0; i < int(p.OwnerCount); i++ {
		next, changed, e := compactV3Reserve(p, st, p.Owners[i], compactV3Terminal, [32]byte{99, byte(i + 1)})
		if e != nil || !changed || next.Revision != st.Revision+1 {
			t.Fatal("terminal reserve", e)
		}
		for j := range st.Owners {
			if j != i && next.Owners[j] != st.Owners[j] {
				t.Fatal("unrelated owner changed")
			}
		}
		if next.Owners[i].History != st.Owners[i].History || next.Owners[i].Pending != st.Owners[i].Pending {
			t.Fatal("history silently dropped")
		}
		st = next
		retry, changed, e := compactV3Reserve(p, st, p.Owners[i], compactV3Terminal, [32]byte{99, byte(i + 1)})
		if e != nil || changed || retry != st {
			t.Fatal("terminal retry writes", e)
		}
		if _, _, e = compactV3Reserve(p, st, p.Owners[i], compactV3Terminal, [32]byte{100, byte(i + 1)}); e == nil {
			t.Fatal("duplicate terminal overwritten")
		}
	}
	if st.Revision != before.Revision+uint64(p.OwnerCount) || !validCompactV3Reservations(p, st) {
		t.Fatal("invalid terminal inventory")
	}
	raw, e := json.Marshal(st)
	if e != nil || len(raw) > compactV3ReservationMaxBytes {
		t.Fatal("physical encoding bound", len(raw), e)
	}
	out := st
	out.Owners[0].Terminal.Revision = out.Revision + 1
	if validCompactV3Reservations(p, out) {
		t.Fatal("future receipt")
	}
	out = st
	out.Owners[0].History[1] = out.Owners[1].History[1]
	if validCompactV3Reservations(p, out) {
		t.Fatal("duplicate history reference")
	}
	if _, _, e = compactV3Reserve(p, st, [32]byte{200}, compactV3Terminal, [32]byte{100}); e == nil {
		t.Fatal("unknown owner")
	}
	t.Logf("logical revision boundary=%d physical history slots=%d reserved terminal slots=%d; not actual grants or elapsed endurance", st.Revision, 2*p.OwnerCount, p.OwnerCount)
}

func TestCompactV3TypedPromotionTransition(t *testing.T) {
	p := compactV3TestProfile()
	st, e := newCompactV3Reservations(p)
	if e != nil {
		t.Fatal(e)
	}
	// Synthetic typed value for transition-only test. The durable publisher
	// must obtain this from the real public verifier, not a caller assertion.
	v := compactV3VerifiedEvidence{Profile: st.Profile, Owner: p.Owners[0], Prior: [32]byte{31}, Successor: [32]byte{32}, PendingRef: [32]byte{33}, AcceptedRef: [32]byte{34}, Generation: 2, GatewayRevision: 3, SourceRevision: 4, PriorDeadline: 100, Deadline: 110, Clock: RoadmapACPRetentionClockFloorV2{Sequence: 2, Lower: 90, Upper: 91}, Request: [16]byte{35}, Device: [32]byte{36}, ClientProof: [32]byte{37}, Binding: [32]byte{38}, Session: [16]byte{39}, Channel: [16]byte{40}}
	if _, _, e := compactV3PromoteVerified(p, st, v); e == nil {
		t.Fatal("missing pending accepted")
	}
	st, _, e = compactV3Reserve(p, st, v.Owner, compactV3Pending, v.PendingRef)
	if e != nil {
		t.Fatal(e)
	}
	bad := v
	bad.PendingRef[0] ^= 1
	if _, _, e := compactV3PromoteVerified(p, st, bad); e == nil {
		t.Fatal("wrong pending")
	}
	next, changed, e := compactV3PromoteVerified(p, st, v)
	if e != nil || !changed || next.Revision != st.Revision+1 || next.Owners[0].Pending != (compactV3Slot{}) || next.Owners[0].Latest.Reference != v.AcceptedRef || next.Owners[0].History[0] != (compactV3Slot{}) || next.Owners[0].Lineage.Current != v.Successor || next.Owners[0].Lineage.Prior != v.Prior || next.Owners[1] != st.Owners[1] {
		t.Fatal("promotion", e)
	}
	retry, changed, e := compactV3PromoteVerified(p, next, v)
	if e != nil || changed || retry != next {
		t.Fatal("exact retry", e)
	}
	if _, _, e = compactV3Reserve(p, next, v.Owner, compactV3Pending, v.PendingRef); e == nil {
		t.Fatal("consumed pending replay")
	}
	second := v
	second.Generation++
	second.Prior = v.Successor
	second.Successor = [32]byte{41}
	second.PendingRef = [32]byte{42}
	second.AcceptedRef = [32]byte{43}
	second.PriorDeadline = v.Deadline
	second.Deadline = 120
	second.Request = [16]byte{44}
	second.Clock = RoadmapACPRetentionClockFloorV2{Sequence: 3, Lower: 101, Upper: 102}
	second.SourceRevision++
	second.GatewayRevision++
	next, _, e = compactV3Reserve(p, next, second.Owner, compactV3Pending, second.PendingRef)
	if e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*compactV3VerifiedEvidence){
		func(q *compactV3VerifiedEvidence) { q.Prior = v.Prior },
		func(q *compactV3VerifiedEvidence) { q.Generation++ },
		func(q *compactV3VerifiedEvidence) { q.SourceRevision = v.SourceRevision },
		func(q *compactV3VerifiedEvidence) { q.GatewayRevision = v.GatewayRevision },
		func(q *compactV3VerifiedEvidence) { q.Clock = v.Clock },
		func(q *compactV3VerifiedEvidence) { q.Request = v.Request },
		func(q *compactV3VerifiedEvidence) { q.Session[0] ^= 1 },
	} {
		q := second
		mutate(&q)
		if _, _, e = compactV3PromoteVerified(p, next, q); e == nil {
			t.Fatal("stale or wrong lineage")
		}
	}
	latest, changed, e := compactV3PromoteVerified(p, next, second)
	if e != nil || !changed || latest.Owners[0].Lineage.Prior != v.Successor || latest.Owners[0].Lineage.Current != second.Successor || latest.Owners[0].History[0].Reference != v.AcceptedRef || latest.Owners[0].Latest.Reference != second.AcceptedRef || latest.Owners[0].History[1] != (compactV3Slot{}) {
		t.Fatal("next generation", e)
	}
	if _, _, e = compactV3PromoteVerified(p, latest, v); e == nil {
		t.Fatal("old promoted record reused")
	}
	third := second
	third.Generation++
	third.Prior = second.Successor
	third.Successor = [32]byte{46}
	third.PendingRef = [32]byte{47}
	third.AcceptedRef = [32]byte{48}
	third.PriorDeadline = second.Deadline
	third.Deadline = 130
	third.Request = [16]byte{49}
	third.Clock = RoadmapACPRetentionClockFloorV2{Sequence: 4, Lower: 111, Upper: 112}
	third.SourceRevision++
	third.GatewayRevision++
	latest, _, e = compactV3Reserve(p, latest, third.Owner, compactV3Pending, third.PendingRef)
	if e != nil {
		t.Fatal("third pending", e)
	}
	for _, mutate := range []func(*compactV3VerifiedEvidence){
		func(q *compactV3VerifiedEvidence) { q.Request = v.Request },
		func(q *compactV3VerifiedEvidence) { q.Successor = v.Prior },
		func(q *compactV3VerifiedEvidence) { q.AcceptedRef = v.AcceptedRef },
	} {
		q := third
		mutate(&q)
		if got, changed, e := compactV3PromoteVerified(p, latest, q); e == nil || changed || got != latest {
			t.Fatal("older retained proof replay")
		}
	}
	latest, changed, e = compactV3PromoteVerified(p, latest, third)
	if e != nil || !changed || latest.Owners[0].Latest.Reference != third.AcceptedRef || latest.Owners[0].History[0].Reference != v.AcceptedRef || latest.Owners[0].History[1].Reference != second.AcceptedRef {
		t.Fatal("third promotion cannot retire current/prior proof prematurely", e)
	}
	if retry, changed, e := compactV3PromoteVerified(p, latest, third); e != nil || changed || retry != latest {
		t.Fatal("latest exact retry", e)
	}
	if _, _, e := compactV3PromoteVerified(p, latest, second); e == nil {
		t.Fatal("retired replay")
	}
	for _, ref := range [][32]byte{v.PendingRef, second.PendingRef, third.PendingRef, third.AcceptedRef} {
		if _, _, e := compactV3Reserve(p, latest, v.Owner, compactV3Pending, ref); e == nil {
			t.Fatal("retained reference replay")
		}
	}
	fourth := third
	fourth.Generation++
	fourth.Prior, fourth.Successor = third.Successor, [32]byte{50}
	fourth.PendingRef, fourth.AcceptedRef = [32]byte{51}, [32]byte{52}
	fourth.PriorDeadline, fourth.Deadline = third.Deadline, 140
	fourth.Request = [16]byte{53}
	fourth.Clock = RoadmapACPRetentionClockFloorV2{Sequence: 5, Lower: 121, Upper: 122}
	fourth.SourceRevision++
	fourth.GatewayRevision++
	latest, _, e = compactV3Reserve(p, latest, fourth.Owner, compactV3Pending, fourth.PendingRef)
	if e != nil {
		t.Fatal("fourth pending", e)
	}
	if got, changed, e := compactV3PromoteVerified(p, latest, fourth); e == nil || changed || got != latest {
		t.Fatal("full history must fail closed")
	}

	terminal, _, e := compactV3Reserve(p, latest, v.Owner, compactV3Terminal, [32]byte{45})
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = compactV3PromoteVerified(p, terminal, second); e == nil {
		t.Fatal("terminal revival")
	}
	if terminal.Owners[0].Lineage != latest.Owners[0].Lineage || terminal.Owners[0].History != latest.Owners[0].History {
		t.Fatal("terminal dropped evidence")
	}
}

func TestCompactV3TypedTerminalByteReserve(t *testing.T) {
	p := compactV3TestProfile()
	high32 := func(n byte) (v [32]byte) {
		for i := range v {
			v[i] = 255
		}
		v[31] = n
		return
	}
	high16 := func(n byte) (v [16]byte) {
		for i := range v {
			v[i] = 255
		}
		v[15] = n
		return
	}
	for i := range p.Owners {
		p.Owners[i] = high32(byte(200 + i))
	}
	st, e := newCompactV3Reservations(p)
	if e != nil {
		t.Fatal(e)
	}
	st.Revision = compactV3MaxRevision - compactV3TerminalRevisionReserve - 28
	var count uint64
	for i := 0; i < int(p.OwnerCount); i++ {
		n := byte(60 + i*20)
		current := high32(n)
		d := uint64(roadmapRetentionV2MaxUnix - 1000)
		for j := 0; j < 3; j++ {
			count++
			v := compactV3VerifiedEvidence{Profile: st.Profile, Owner: p.Owners[i], Prior: current, Successor: high32(n + byte(j) + 1), PendingRef: high32(n + 5 + byte(j)), AcceptedRef: high32(n + 9 + byte(j)), Generation: uint64(j + 2), GatewayRevision: 65000 + count, SourceRevision: 65010 + count, PriorDeadline: d, Deadline: d + 10, Clock: RoadmapACPRetentionClockFloorV2{Sequence: math.MaxUint64 - 100 + count, Lower: d - 10, Upper: d - 9}, Request: high16(n + 13 + byte(j)), Device: high32(211 + byte(i)), ClientProof: high32(215 + byte(i)), Binding: high32(219 + byte(i)), Session: high16(223 + byte(i)), Channel: high16(227 + byte(i))}
			// Use globally nondecreasing clock bounds while maintaining owner deadlines.
			v.PriorDeadline += uint64(i) * 30
			v.Deadline += uint64(i) * 30
			v.Clock.Lower += uint64(i) * 30
			v.Clock.Upper += uint64(i) * 30
			st, _, e = compactV3Reserve(p, st, v.Owner, compactV3Pending, v.PendingRef)
			if e != nil {
				t.Fatal("budget", e)
			}
			st, _, e = compactV3PromoteVerified(p, st, v)
			if e != nil {
				t.Fatal("promotion byte budget", e)
			}
			current = v.Successor
			d += 10
		}
		st, _, e = compactV3Reserve(p, st, p.Owners[i], compactV3Pending, high32(n+17))
		if e != nil {
			t.Fatal("pending reserve", e)
		}
	}
	if st.Revision != compactV3MaxRevision-compactV3TerminalRevisionReserve {
		t.Fatal("boundary")
	}
	before := st
	for i := 0; i < int(p.OwnerCount); i++ {
		st, _, e = compactV3Reserve(p, st, p.Owners[i], compactV3Terminal, high32(240+byte(i)))
		if e != nil {
			t.Fatal("terminal byte reserve failed", i, e)
		}
		if st.Owners[i].Lineage != before.Owners[i].Lineage || st.Owners[i].HistoryMeta != before.Owners[i].HistoryMeta || st.Owners[i].Latest != before.Owners[i].Latest || st.Owners[i].LatestMeta != before.Owners[i].LatestMeta || st.Owners[i].Pending != before.Owners[i].Pending {
			t.Fatal("history lost")
		}
	}
	raw, e := json.Marshal(st)
	if e != nil || len(raw) > compactV3ReservationMaxBytes || len(raw)+512 > compactV3SignedMaxBytes {
		t.Fatal("encoded terminal budget", len(raw), e)
	}
	t.Logf("4 owners, 8 retired history records, 4 latest, 4 pending, 4 terminal slots, high-byte canonical state bytes=%d cap=%d", len(raw), compactV3ReservationMaxBytes)
}
