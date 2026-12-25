//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAuthorityV3DurableRevisionBoundary(t *testing.T) {
	p := compactV3TestProfile()
	p.OwnerCount = 2
	p.Owners[2] = [32]byte{}
	p.Owners[3] = [32]byte{}
	gp, g, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Gateway = [32]byte(gp)
	sp, source, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Source = [32]byte(sp)
	op, operator, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Operator = [32]byte(op)
	h := func(x string) [32]byte { return sha256.Sum256([]byte(x)) }
	floor := func(rev uint64) RoadmapACPRetentionFloorV2 {
		f := RoadmapACPRetentionFloorV2{SourceOperator: p.SourceOperator, Profile: p.SourceProfile, Generation: rev, Checkpoint: h(fmt.Sprintf("source-%d", rev))}
		m := append([]byte("NBSR-DESKTOP-LAB-POLICY-ANCHOR-v1\x00"), p.Scope[:]...)
		m = append(m, f.Checkpoint[:]...)
		m = binary.BigEndian.AppendUint64(m, rev)
		f.SignedEvidence = ed25519.Sign(source, m)
		return f
	}
	now := int64(1780000000)
	var initial []authorityV3Initial
	var pops [2]ed25519.PrivateKey
	floor0 := floor(1)
	profile, e := authorityV3ProfilePin(p)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		pub, pop, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		pops[i] = pop
		row := authorityV3Row{Owner: p.Owners[i], Device: h(fmt.Sprintf("device-%d", i)), Proof: [32]byte(pub), Current: h(fmt.Sprintf("grant-%d", i)), Binding: h(fmt.Sprintf("binding-%d", i)), Session: [16]byte{byte(i + 1)}, Channel: [16]byte{byte(i + 3)}, Generation: 1, Deadline: now + 1, HardDeadline: now + 180}
		init, e := signAuthorityV3Initial(p, row, floor0, source)
		if e != nil {
			t.Fatal(e)
		}
		initial = append(initial, init)
	}
	store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	pin, e := store.provision(p, initial, floor0, g)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.provision(p, initial, floor0, g); e == nil {
		t.Fatal("reprovision")
	}
	firstPin := pin
	var latest authorityV3Applied
	for n := 0; n < 130; n++ {
		st, e := store.read(p, pin)
		if e != nil {
			t.Fatal(e)
		}
		i := n % 2
		r := st.Rows[i]
		d := acpSuccessorDecision{Request: renewalLabRequest{Installation: p.Installation, Device: r.Device, Proof: r.Proof, Binding: r.Binding, Service: p.Service, Session: r.Session, Channel: r.Channel, Previous: r.Current, Request: [16]byte{byte(n + 1)}, Generation: r.Generation, Seconds: uint64(r.Deadline - now + 1)}, Owner: r.Owner, Successor: h(fmt.Sprintf("successor-%d", n)), Generation: r.Generation + 1, Revision: st.Revision + 1, IssuedAt: uint64(now), Deadline: r.Deadline + 1}
		oldPin := pin
		signed, e := signRenewalLabRequest(d.Request, pops[i])
		if e != nil {
			t.Fatal(e)
		}
		proof, newPin, e := store.prepare(p, pin, d, signed, now, g)
		if e != nil {
			t.Fatalf("prepare %d: %v", n, e)
		}
		if proof.Body.Profile != profile || proof.Body.Checkpoint != newPin {
			t.Fatal("proof binding")
		}
		pending, e := store.read(p, newPin)
		if e != nil {
			t.Fatal(e)
		}
		if pending.allows(r.Owner, r.Device, r.Proof, d.Successor, now, true) || pending.allows(r.Owner, r.Device, r.Proof, r.Current, now, true) || !pending.allows(r.Owner, r.Device, r.Proof, r.Current, now, false) {
			t.Fatal("provisional permission")
		}
		if _, _, e = store.prepare(p, oldPin, d, signed, now, g); e == nil {
			t.Fatal("stale CAS")
		}
		ackFloor := floor(uint64(n + 2))
		ack, e := signAuthorityV3Outcome(store, p, newPin, proof, d, ackFloor, source)
		if e != nil {
			t.Fatal(e)
		}
		if n == 0 {
			if _, e = signAuthorityV3Outcome(store, p, oldPin, proof, d, ackFloor, source); e == nil {
				t.Fatal("wrong independently expected applied pin")
			}
			wrong := d
			wrong.Owner = p.Owners[1]
			if _, e = signAuthorityV3Outcome(store, p, newPin, proof, wrong, ackFloor, source); e == nil {
				t.Fatal("source wrong expected decision")
			}
			if _, e = signAuthorityV3Outcome(store, p, newPin, proof, d, ackFloor, g); e == nil {
				t.Fatal("wrong source signing role")
			}
			if _, e = signAuthorityV3Outcome(store, p, newPin, proof, d, floor0, source); e == nil {
				t.Fatal("source floor rollback")
			}
			other := p
			other.Policy[0] ^= 1
			if validAuthorityV3Applied(other, proof) {
				t.Fatal("cross profile")
			}
			legacyBody := renewalLabReceiptBody{Request: d.Request, Successor: d.Successor, Generation: d.Generation, Revision: d.Revision, AcceptedAt: now, Deadline: d.Deadline, ACP: &acpRenewalReceiptContext{Owner: d.Owner, Snapshot: h("snapshot"), IssuedAt: uint64(now), Checkpoint: &newPin}}
			legacy := RoadmapACPCommitProof{Body: legacyBody, GatewaySignature: proof.Signature, ReceiptDigest: h("receipt")}
			if validACPCommitProof(legacy, p.Gateway) {
				t.Fatal("V3 signature replayed as V2")
			}
			legacyMsg, e := renewalLabSigningBytes(renewalLabReceiptDomain, legacyBody)
			if e != nil {
				t.Fatal(e)
			}
			wrongDomain := proof
			wrongDomain.Signature = [64]byte(ed25519.Sign(g, legacyMsg))
			if validAuthorityV3Applied(p, wrongDomain) {
				t.Fatal("V2 signature replayed as V3")
			}
			oldMsg, _ := authorityV3Bytes(authorityV3AppliedDomain, proof.Body, renewalLabMaxBody)
			if ed25519.Verify(p.Source[:], oldMsg, proof.Signature[:]) {
				t.Fatal("wrong signer verified")
			}
		}

		bad := ack
		bad.Signature[0] ^= 1
		if _, e = store.confirm(p, newPin, bad, ackFloor, now, g); e == nil {
			t.Fatal("bad ACK accepted")
		}
		if _, e = store.confirm(p, newPin, ack, floor(uint64(n+3)), now, g); e == nil {
			t.Fatal("wrong source floor accepted")
		}
		pin, e = store.confirm(p, newPin, ack, ackFloor, now, g)
		if e != nil {
			t.Fatalf("confirm %d: %v", n, e)
		}
		active, e := store.read(p, pin)
		if e != nil || !active.allows(r.Owner, r.Device, r.Proof, d.Successor, now, true) || active.allows(r.Owner, r.Device, r.Proof, r.Current, now, false) {
			t.Fatal("activation", e)
		}
		if _, e = store.confirm(p, newPin, ack, ackFloor, now, g); e == nil {
			t.Fatal("stale pending accepted")
		}
		latest = proof
	}
	st, e := store.read(p, pin)
	if e != nil || st.Revision != 261 || st.Rows[0].Generation != 66 || st.Rows[1].Generation != 66 {
		t.Fatal("actual durable synthetic crossing", e, st.Revision)
	}
	if validACPLineageDecision(latest.Body.Decision) {
		t.Fatal("legacy accepted >256")
	}
	if _, e = store.read(p, firstPin); e == nil {
		t.Fatal("rollback accepted")
	}
	replay := st.Rows[0]
	d := latest.Body.Decision
	d.Owner = replay.Owner
	d.Request.Device = replay.Device
	d.Request.Proof = replay.Proof
	d.Request.Binding = replay.Binding
	d.Request.Session = replay.Session
	d.Request.Channel = replay.Channel
	d.Request.Previous = replay.Current
	d.Request.Generation = replay.Generation
	d.Generation = replay.Generation + 1
	d.Revision = st.Revision + 1
	d.Deadline = replay.Deadline + 1
	signed, e := signRenewalLabRequest(d.Request, pops[0])
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = store.prepare(p, pin, d, signed, now, g); e == nil {
		t.Fatal("replayed request/digest")
	}
	terminal, e := signAuthorityV3Terminal(p, pin, st.Rows[1], st.Revision+1, operator)
	if e != nil {
		t.Fatal(e)
	}
	next, e := store.revoke(p, pin, terminal, g)
	if e != nil {
		t.Fatal(e)
	}
	final, e := store.read(p, next)
	if e != nil || !final.Rows[1].Terminal || final.allows(st.Rows[1].Owner, st.Rows[1].Device, st.Rows[1].Proof, st.Rows[1].Current, now, false) || !final.allows(replay.Owner, replay.Device, replay.Proof, replay.Current, now, true) {
		t.Fatal("selective terminal", e)
	}
	files, e := os.ReadDir(store.Dir)
	if e != nil || len(files) != 1 {
		t.Fatal("unbounded durable files", e, len(files))
	}
	t.Logf("synthetic signed durable policy rev=%d exact replay entries=%d; two owners, no actual traffic", final.Revision, len(final.Replay)/authorityV3ReplayWidth)
	// A separate synthetic near-ceiling signed checkpoint; not a claim of
	// having executed the intervening 65k transitions.
	boundary := st
	boundary.Revision = compactV3MaxRevision - compactV3TerminalRevisionReserve - 2
	boundary.Previous = pin
	bstore := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	bpin, e := bstore.publish(p, boundary, g)
	if e != nil {
		t.Fatal(e)
	}
	r := boundary.Rows[0]
	nd := acpSuccessorDecision{Request: renewalLabRequest{Installation: p.Installation, Device: r.Device, Proof: r.Proof, Binding: r.Binding, Service: p.Service, Session: r.Session, Channel: r.Channel, Previous: r.Current, Request: [16]byte{250}, Generation: r.Generation, Seconds: uint64(r.Deadline - now + 1)}, Owner: r.Owner, Successor: h("boundary"), Generation: r.Generation + 1, Revision: boundary.Revision + 1, IssuedAt: uint64(now), Deadline: r.Deadline + 1}
	nr, e := signRenewalLabRequest(nd.Request, pops[0])
	if e != nil {
		t.Fatal(e)
	}
	pr, pp, e := bstore.prepare(p, bpin, nd, nr, now, g)
	if e != nil {
		t.Fatal(e)
	}
	af := floor(200)
	a2, e := signAuthorityV3Outcome(bstore, p, pp, pr, nd, af, source)
	if e != nil {
		t.Fatal(e)
	}
	bp, e := bstore.confirm(p, pp, a2, af, now, g)
	if e != nil {
		t.Fatal(e)
	}
	bs, e := bstore.read(p, bp)
	if e != nil || bs.Revision != compactV3MaxRevision-compactV3TerminalRevisionReserve {
		t.Fatal("reserve boundary", e, bs.Revision)
	}
	nextD := nd
	nextD.Request.Previous = nd.Successor
	nextD.Request.Generation = nd.Generation
	nextD.Request.Request = [16]byte{251}
	nextD.Successor = h("over boundary")
	nextD.Generation++
	nextD.Revision++
	nextD.Revision++
	nextD.Deadline++
	nextD.Request.Seconds++
	nr2, e := signRenewalLabRequest(nextD.Request, pops[0])
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = bstore.prepare(p, bp, nextD, nr2, now, g); e == nil {
		t.Fatal("spent terminal reserve")
	}
	terminal2, e := signAuthorityV3Terminal(p, bp, bs.Rows[0], bs.Revision+1, operator)
	if e != nil {
		t.Fatal(e)
	}
	bp2, e := bstore.revoke(p, bp, terminal2, g)
	if e != nil {
		t.Fatal("terminal reserve unavailable", e)
	}
	bs2, e := bstore.read(p, bp2)
	if e != nil || !bs2.Rows[0].Terminal || bs2.Rows[1].Terminal {
		t.Fatal("terminal boundary", e)
	}

}

func TestAuthorityV3ReplayStorageBound(t *testing.T) {
	p := compactV3TestProfile()
	pub, gateway, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Gateway = [32]byte(pub)
	profile, e := authorityV3ProfilePin(p)
	if e != nil {
		t.Fatal(e)
	}
	hash := func(x string) [32]byte { return sha256.Sum256([]byte(x)) }
	st := authorityV3State{Profile: profile, Previous: hash("prior"), Revision: 4096, SourceFloor: 1024, SourceCheckpoint: hash("source")}
	for i := 0; i < 4; i++ {
		r := authorityV3Row{Owner: p.Owners[i], Device: hash(fmt.Sprintf("device%d", i)), Proof: hash(fmt.Sprintf("proof%d", i)), Binding: hash(fmt.Sprintf("binding%d", i)), Session: [16]byte{byte(i + 1)}, Channel: [16]byte{byte(i + 5)}, Generation: 256, Deadline: 1780000200, HardDeadline: 1780000300, LastApplied: hash(fmt.Sprintf("applied%d", i))}
		for n := 0; n < 256; n++ {
			request := [16]byte{}
			if n != 0 {
				request = [16]byte{byte(i + 1), byte(n)}
			}
			r.Current = hash(fmt.Sprintf("digest-%d-%d", i, n))
			st.Replay = authorityV3ReplayAppend(st.Replay, i, request, r.Current)
		}
		st.Rows[i] = r
	}
	store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	pin, e := store.publish(p, st, gateway)
	if e != nil {
		t.Fatal(e)
	}
	got, e := store.read(p, pin)
	if e != nil || len(got.Replay) != 4*256*authorityV3ReplayWidth {
		t.Fatal("replay bound", e)
	}
	info, e := os.Stat(filepath.Join(store.Dir, coldCheckpointFile))
	if e != nil || info.Size() > authorityV3MaxState {
		t.Fatal("storage bound", e)
	}
	t.Logf("four-owner exact replay entries=%d replay bytes=%d signed checkpoint bytes=%d cap=%d", len(got.Replay)/authorityV3ReplayWidth, len(got.Replay), info.Size(), authorityV3MaxState)
	bad := st
	bad.Rows[0].Current = [32]byte(st.Replay[17:49])
	if _, e = store.publish(p, bad, gateway); e == nil {
		t.Fatal("old digest in valid replay accepted as current")
	}
	if _, e = store.read(p, pin); e != nil {
		t.Fatal("valid state overwritten")
	}
	raw, e := readColdCheckpoint(store.Dir)
	if e != nil {
		t.Fatal(e)
	}
	var cp authorityV3Checkpoint
	if json.Unmarshal(raw, &cp) != nil {
		t.Fatal("decode")
	}
	cp.Signature[0] ^= 1
	wrong, _ := json.Marshal(cp)
	if e = writeColdCheckpoint(store.Dir, wrong); e != nil {
		t.Fatal(e)
	}
	if _, e = store.read(p, pin); e == nil {
		t.Fatal("tampered checkpoint")
	}
	if _, e = store.read(p, sha256.Sum256(wrong)); e == nil {
		t.Fatal("tampered signature even with recomputed pin")
	}
}
