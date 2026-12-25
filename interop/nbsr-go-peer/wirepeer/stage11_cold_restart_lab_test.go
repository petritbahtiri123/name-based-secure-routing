//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestSplitMultiColdRestartFreshGrant(t *testing.T) {
	for _, target := range []int{0, 1} {
		t.Run([]string{"revoke-first", "revoke-second"}[target], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			g, sign := splitMultiGate(t, 4)
			scope := (ingressPolicy{}).routeScope()
			g.commissioned = &scope
			issuerPub, issuer, e := ed25519.GenerateKey(nil)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(issuer)
			receiptPub, e := g.enableWithdrawalReceipts()
			if e != nil {
				t.Fatal(e)
			}
			receiptKey := append(ed25519.PrivateKey(nil), g.withdrawalSigner...)
			defer clear(receiptKey)
			defer clear(g.withdrawalSigner)
			journal := ownedWirepeerTestDir(t)
			policy := sha256.Sum256([]byte("stage11-ingress-policy"))
			if g.enableColdJournal(journal, [32]byte(g.operator), policy) == nil || g.enableColdJournal(journal, [32]byte(receiptPub), policy) == nil {
				t.Fatal("signing roles reused")
			}
			if e = g.enableColdJournal(journal, [32]byte(issuerPub), policy); e != nil {
				t.Fatal(e)
			}
			server, e := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
			if e != nil {
				t.Fatal(e)
			}
			var hits atomic.Int32
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); _, _ = io.WriteString(w, "cold-ok") }))
			defer origin.Close()
			bind := func(g *liveLabGate) *liveGatewayFixture {
				gw, e := bindLiveGatewayAt(ctx, g, netip.MustParseAddrPort("127.0.0.1:0"), server, [32]byte(issuerPub), netip.MustParseAddrPort(origin.Listener.Addr().String()), nil)
				if e != nil {
					t.Fatal(e)
				}
				return gw
			}
			oldGateway := bind(g)
			oldClosed := false
			defer func() {
				if !oldClosed {
					_ = oldGateway.close()
				}
			}()
			clients := make([]*liveClientFixture, 2)
			bindings := make([]liveBinding, 2)
			oldWires := make([][]byte, 2)
			configure := func(c *liveClientFixture, b liveBinding, wire []byte, address string) {
				ready := c.ready
				ready.Endpoint = address
				proof := c.public()
				p := ingressPolicy{issuer: issuerPub, proof: proof[:], digest: b.Digest, scope: &scope}
				c.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: scope.service}, Transport: &roadmapEndpoint{scope: scope, ready: ready, policy: p, wire: wire, proof: c.proof, cert: c.tls.Leaf}}
			}
			issue := func(c *liveClientFixture, owner [32]byte) (liveBinding, []byte) {
				proof := c.public()
				now := uint64(time.Now().Unix())
				p, wire, e := issueIngressWithFixtureSigner(now, proof[:], 30, issuer)
				if e != nil {
					t.Fatal(e)
				}
				return liveBinding{Leaf: c.tls.Certificate[0], Proof: proof, Digest: p.digest, Expires: int64(now + 30), ACPOwner: &owner}, wire
			}
			perform := func(c *liveClientFixture, number int) {
				s, e := splitMultiOpen(ctx, c.client, fmt.Sprintf("%032x", number))
				if e != nil {
					t.Fatal(e)
				}
				defer s.close()
				data, e := io.ReadAll(s.body)
				if e != nil || string(data) != "cold-ok" {
					t.Fatal("unexpected application result")
				}
			}
			for i := range clients {
				clients[i], e = makeLiveClientForScope(ownedWirepeerTestDir(t), fmt.Sprintf("device-%d", i), server, time.Minute, scope)
				if e != nil {
					t.Fatal(e)
				}
				defer clear(clients[i].proof)
				owner := sha256.Sum256([]byte(fmt.Sprintf("owner-%d", i)))
				bindings[i], oldWires[i] = issue(clients[i], owner)
				defer clear(oldWires[i])
				configure(clients[i], bindings[i], oldWires[i], oldGateway.listener.Addr().String())
			}
			first := liveSnapshot{Installation: g.installation, Service: scope.service, Revision: 1, Expires: time.Now().Add(time.Minute).Unix(), Routes: bindings}
			if e = g.apply(first, sign(first)); e != nil {
				t.Fatal(e)
			}
			perform(clients[0], 1)
			perform(clients[1], 2)
			revoked := first
			revoked.Revision = 2
			revoked.Routes = []liveBinding{bindings[1-target]}
			if e = g.apply(revoked, sign(revoked)); e != nil {
				t.Fatal(e)
			}
			if !sharedACPDenied(ctx, clients[target]) {
				t.Fatal("revoked target admitted")
			}
			perform(clients[1-target], 3)
			// A valid but not applied source candidate must not cross the restart.
			unknown, unknownWire := issue(clients[1-target], *bindings[1-target].ACPOwner)
			defer clear(unknownWire)
			anchor, e := g.coldPin()
			if e != nil {
				t.Fatal(e)
			}
			if e = oldGateway.close(); e != nil {
				t.Fatal(e)
			}
			oldClosed = true
			freshGate := func(floor string) *liveLabGate {
				n := &liveLabGate{installation: g.installation, operator: g.operator, floor: floor, capacity: 4, commissioned: &scope}
				if _, e := n.enablePinnedWithdrawalReceipts(receiptKey, [32]byte(receiptPub)); e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { clear(n.withdrawalSigner) })
				return n
			}
			// The expected pin is retained outside the journal; no old floor
			// or same/higher stale signed policy is accepted without it.
			for _, bad := range []coldRestartPin{
				func() coldRestartPin { p := anchor; p.Installation[0] ^= 1; return p }(),
				func() coldRestartPin { p := anchor; p.Revision++; return p }(),
				func() coldRestartPin { p := anchor; p.Snapshot[0] ^= 1; return p }(),
				func() coldRestartPin { p := anchor; p.Checkpoint[0] ^= 1; return p }(),
				func() coldRestartPin { p := anchor; p.ReceiptPin[0] ^= 1; return p }(),
			} {
				n := freshGate(g.floor)
				if n.restoreColdJournal(journal, bad) == nil {
					t.Fatal("bad restart pin accepted")
				}
				if n.apply(first, sign(first)) == nil || n.permits(bindings[target].Digest) {
					t.Fatal("rejected startup authorized use")
				}
			}
			if freshGate(ownedWirepeerTestDir(t)).restoreColdJournal(journal, anchor) == nil {
				t.Fatal("missing floor accepted")
			}
			if freshGate(g.floor).restoreColdJournal(ownedWirepeerTestDir(t), anchor) == nil {
				t.Fatal("missing checkpoint accepted")
			}
			corrupted := ownedWirepeerTestDir(t)
			raw, e := os.ReadFile(filepath.Join(journal, coldCheckpointFile))
			if e != nil {
				t.Fatal(e)
			}
			raw[len(raw)/2] ^= 1
			if e = os.WriteFile(filepath.Join(corrupted, coldCheckpointFile), raw, 0600); e != nil {
				t.Fatal(e)
			}
			if freshGate(g.floor).restoreColdJournal(corrupted, anchor) == nil {
				t.Fatal("corrupt checkpoint accepted")
			}
			child := startColdRestartWorker(t, ctx, coldWorkerStart{Journal: journal, Floor: g.floor, Anchor: anchor, ReceiptKey: receiptKey, ServerCertificate: server.Certificate[0], ServerKey: server.PrivateKey.(ed25519.PrivateKey), Origin: origin.Listener.Addr().String()})
			defer child.close(t)

			for i := range clients {
				configure(clients[i], bindings[i], oldWires[i], child.address)
				if !sharedACPDenied(ctx, clients[i]) {
					t.Fatal("old grant after restart accepted")
				}
			}
			if !errors.Is(child.apply(first, sign(first)), errLiveLab) || !errors.Is(child.apply(revoked, sign(revoked)), errLiveLab) {
				t.Fatal("stale exact signed snapshot accepted")
			}
			challenge := child.challenge
			forged := first
			forged.Revision = 3
			forged.Recovery = &challenge
			if !errors.Is(child.apply(forged, sign(forged)), errLiveLab) {
				t.Fatal("old digests accepted under higher revision")
			}
			if !errors.Is(child.prepare(unknown, unknownWire, nil), errLiveLab) {
				t.Fatal("pre-restart pending candidate accepted")
			}
			forged.Routes = []liveBinding{unknown}
			if !errors.Is(child.apply(forged, sign(forged)), errLiveLab) {
				t.Fatal("unverified unknown candidate admitted")
			}
			// Strictly later issuance time required. No extension of any grant
			// or bypass of actual wire-grant signature checks.
			timer := time.NewTimer(time.Until(time.Unix(time.Now().Unix()+1, 0).Add(50 * time.Millisecond)))
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			signFresh := func(b liveBinding) []byte {
				proof, e := child.proof(b)
				if e != nil {
					t.Fatal(e)
				}
				msg, e := coldFreshSigningBytes(proof)
				if e != nil {
					t.Fatal(e)
				}
				return ed25519.Sign(issuer, msg)
			}
			if !errors.Is(child.prepare(unknown, unknownWire, signFresh(unknown)), errLiveLab) {
				t.Fatal("pre-restart candidate accepted after clock advanced")
			}
			fresh, wire := issue(clients[1-target], *bindings[1-target].ACPOwner)
			defer clear(wire)
			proofSig := signFresh(fresh)
			badSig := append([]byte(nil), proofSig...)
			badSig[0] ^= 1
			if !errors.Is(child.prepare(fresh, wire, badSig), errLiveLab) {
				t.Fatal("forged source freshness proof accepted")
			}
			if e = child.prepare(fresh, wire, proofSig); e != nil {
				t.Fatal(e)
			}
			next := forged
			next.Routes = []liveBinding{fresh}
			wrongOwner := sha256.Sum256([]byte("wrong owner"))
			wrongBinding := fresh
			wrongBinding.ACPOwner = &wrongOwner
			wrongSnapshot := next
			wrongSnapshot.Routes = []liveBinding{wrongBinding}
			if !errors.Is(child.apply(wrongSnapshot, sign(wrongSnapshot)), errLiveLab) {
				t.Fatal("prepared admission rebound to another owner")
			}
			unchallenged := next
			unchallenged.Recovery = nil
			if !errors.Is(child.apply(unchallenged, sign(unchallenged)), errLiveLab) {
				t.Fatal("fresh restart challenge omitted")
			}
			if e = child.apply(next, sign(next)); e != nil {
				t.Fatal(e)
			}
			configure(clients[1-target], fresh, wire, child.address)
			perform(clients[1-target], 4)
			if !sharedACPDenied(ctx, clients[target]) || hits.Load() != 4 {
				t.Fatal("revoked access or origin receipt mismatch")
			}
			// After successful fresh policy, the next recovery must retain all
			// former digests, including the just-active fresh grant.
			newest, e := child.pin()
			if e != nil {
				t.Fatal(e)
			}
			child.close(t)
			if newest.Revision != 3 || freshGate(g.floor).restoreColdJournal(journal, anchor) == nil {
				t.Fatal("old independent floor accepted")
			}
			newer := freshGate(g.floor)
			if e = newer.restoreColdJournal(journal, newest); e != nil {
				t.Fatal(e)
			}
			if newer.permits(fresh.Digest) || newer.permits(bindings[0].Digest) || newer.permits(bindings[1].Digest) {
				t.Fatal("reopen restored authority")
			}
		})
	}
}

func TestSplitMultiColdCheckpointWriteFailure(t *testing.T) {
	g, sign := splitMultiGate(t, 4)
	scope := (ingressPolicy{}).routeScope()
	g.commissioned = &scope
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	receiptPub, e := g.enableWithdrawalReceipts()
	if e != nil {
		t.Fatal(e)
	}
	defer clear(g.withdrawalSigner)
	dir := ownedWirepeerTestDir(t)
	if e = g.enableColdJournal(dir, [32]byte(pub), sha256.Sum256([]byte("policy"))); e != nil {
		t.Fatal(e)
	}
	expiry := time.Now().Add(30 * time.Second).Unix()
	b := splitMultiBinding(t, expiry)
	owner := sha256.Sum256([]byte("owner"))
	b.ACPOwner = &owner
	snap := liveSnapshot{Installation: g.installation, Service: scope.service, Revision: 1, Expires: expiry, Routes: []liveBinding{b}}
	if e = g.apply(snap, sign(snap)); e != nil {
		t.Fatal(e)
	}
	_, active, release, ok := g.authorize(t.Context(), b.Leaf)
	if !ok {
		t.Fatal("initial access denied")
	}
	defer release()
	anchor, e := g.coldPin()
	if e != nil {
		t.Fatal(e)
	}
	// Inject an unavailable checkpoint directory after the actual floor
	// advancement. It must poison this gateway and cancel existing use.
	g.cold.dir = filepath.Join(dir, "absent")
	newer := snap
	newer.Revision = 2
	newer.Routes = nil
	if g.apply(newer, sign(newer)) == nil {
		t.Fatal("checkpoint storage failure accepted")
	}
	if active.Err() == nil || g.permits(b.Digest) || g.apply(snap, sign(snap)) == nil {
		t.Fatal("gateway did not fail closed")
	}
	if _, e = g.coldPin(); e == nil {
		t.Fatal("failed checkpoint returned a pin")
	}
	n := &liveLabGate{installation: g.installation, operator: g.operator, floor: g.floor, capacity: 4, commissioned: &scope}
	if _, e = n.enablePinnedWithdrawalReceipts(g.withdrawalSigner, [32]byte(receiptPub)); e != nil {
		t.Fatal(e)
	}
	defer clear(n.withdrawalSigner)
	if n.restoreColdJournal(dir, anchor) == nil || n.apply(snap, sign(snap)) == nil {
		t.Fatal("previous checkpoint reopened after failed update")
	}
}

func TestSplitMultiColdRenewableCheckpointWriteFailure(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	registry, e := newSplitDeviceRegistry(installation, 4, 2)
	if e != nil {
		t.Fatal(e)
	}
	pub, operator, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	_, issuerKey, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	scope := (ingressPolicy{}).routeScope()
	g := &liveLabGate{installation: installation, operator: pub, floor: ownedWirepeerTestDir(t), capacity: 4, commissioned: &scope}
	a := &splitMultiAuthority{registry: registry, gate: g, operator: operator, issuer: issuerKey, grants: make(map[string]*splitMultiAuthorization), capabilities: make(map[string][32]byte), renewal: &renewalLabState{leases: make(map[string]*renewalLabLease), entitlements: make(map[string]int64), usedGrants: make(map[[32]byte]bool), lastUnix: now.Unix()}}
	g.renewal = a
	issuer := a.issuer.Public().(ed25519.PublicKey)
	policy := sha256.Sum256([]byte("stage11-ingress-policy"))
	receiptPin, e := g.enableWithdrawalReceipts()
	if e != nil {
		t.Fatal(e)
	}
	defer clear(g.withdrawalSigner)
	defer clear(a.issuer)
	defer clear(a.operator)
	a.acpRenewal = &acpRenewalLab{issuer: issuer, pin: receiptPin, policy: policy, candidates: make(map[[32]byte]acpRenewalCandidate)}
	dir := ownedWirepeerTestDir(t)
	if e = g.enableRenewableColdJournal(dir, [32]byte(issuer), policy); e != nil {
		t.Fatal(e)
	}
	expiry := now.Add(30 * time.Second).Unix()
	labels := []string{"first", "second"}
	var routes []liveBinding
	var contexts []context.Context
	for _, label := range labels {
		b := splitMultiBinding(t, expiry)
		owner := sha256.Sum256([]byte(label))
		b.ACPOwner = &owner
		routes = append(routes, b)
		a.grants[label] = &splitMultiAuthorization{binding: b, wire: []byte("synthetic")}
		a.capabilities[label] = b.Digest
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		contexts = append(contexts, ctx)
		a.renewal.leases[label] = &renewalLabLease{ctx: ctx, cancel: cancel, original: b.Digest, current: b.Digest}
		a.renewal.entitlements[label] = expiry
	}
	a.mu.Lock()
	if e = a.applyChangeLocked(now, map[string]bool{}, nil); e != nil {
		a.mu.Unlock()
		t.Fatal(e)
	}
	g.cold.dir = filepath.Join(dir, "absent")
	e = a.applyLocked(now, "first", nil)
	leases, grants, caps := len(a.renewal.leases), len(a.grants), len(a.capabilities)
	a.mu.Unlock()
	if e == nil || leases != 0 || grants != 0 || caps != 0 {
		t.Fatal("failed renewable checkpoint left admission state")
	}
	for i, ctx := range contexts {
		if ctx.Err() == nil || g.permits(routes[i].Digest) {
			t.Fatal("failed durable update left stream alive")
		}
	}
	if _, e = g.coldPin(); e == nil {
		t.Fatal("failed checkpoint yielded a usable pin")
	}
}

// A source commitment must be independently signed and bound to the exact
// gateway receipt, not merely the fact that a successor was applied.
func TestSplitMultiACPSourceCommitOutcome(t *testing.T) {
	gatePub, gateKey, _ := ed25519.GenerateKey(nil)
	srcPub, srcKey, _ := ed25519.GenerateKey(nil)
	defer clear(gateKey)
	defer clear(srcKey)
	now := time.Now().Unix()
	digest := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	grant := []byte("synthetic opaque grant")
	req := renewalLabRequest{Installation: randomFixtureID(), Device: digest("leaf"), Proof: digest("proof"), Binding: digest("binding"), Service: "service.example", Session: randomFixtureID(), Channel: randomFixtureID(), Previous: digest("prior"), Request: randomFixtureID(), Generation: 1, Seconds: 15}
	checkpoint := digest("checkpoint")
	body := renewalLabReceiptBody{Request: req, Successor: sha256.Sum256(grant), Generation: 2, Revision: 2, AcceptedAt: now, Deadline: now + 15, ACP: &acpRenewalReceiptContext{Owner: digest("owner"), Snapshot: digest("snapshot"), IssuedAt: uint64(now), Checkpoint: &checkpoint}}
	msg, _ := renewalLabSigningBytes(renewalLabReceiptDomain, body)
	raw, _ := json.Marshal(renewalLabReceipt{Body: body, Grant: grant, Signature: [64]byte(ed25519.Sign(gateKey, msg))})
	proof, err := VerifyRoadmapACPCommitReceipt(raw, [32]byte(gatePub), body.ACP.Owner, req.Previous, body.Successor, 1, sha256.Sum256(req.Proof[:]), uint64(now))
	if err != nil {
		t.Fatal(err)
	}
	ack, err := SignRoadmapACPCommitOutcome(proof, 7, srcKey)
	if err != nil {
		t.Fatal(err)
	}
	dir, floor := ownedWirepeerTestDir(t), ownedWirepeerTestDir(t)
	for i := uint64(1); i <= 2; i++ {
		if err = os.WriteFile(filepath.Join(floor, strconv.FormatUint(i, 10)), body.ACP.Snapshot[:], 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = persistACPCommitOutcome(dir, floor, ack, proof, [32]byte(gatePub), [32]byte(srcPub)); err != nil {
		t.Fatal(err)
	}
	if _, err = readACPCommitOutcome(dir, floor, proof, [32]byte(gatePub), [32]byte(srcPub)); err != nil {
		t.Fatal(err)
	}
	if _, err = readACPCommitOutcome(dir, floor, proof, [32]byte(gatePub), [32]byte(gatePub)); err == nil {
		t.Fatal("gateway cannot assert source outcome")
	}
	bad := ack
	bad.Signature[0] ^= 1
	if verifyACPCommitOutcome(bad, proof, [32]byte(gatePub), [32]byte(srcPub)) == nil {
		t.Fatal("modified signature accepted")
	}
	bad = ack
	bad.SourceRevision++
	if verifyACPCommitOutcome(bad, proof, [32]byte(gatePub), [32]byte(srcPub)) == nil {
		t.Fatal("modified CAS revision accepted")
	}
	bad = ack
	bad.Proof.ReceiptDigest[0] ^= 1
	if verifyACPCommitOutcome(bad, proof, [32]byte(gatePub), [32]byte(srcPub)) == nil {
		t.Fatal("modified receipt hash accepted")
	}
	if persistACPCommitOutcome(dir, floor, ack, proof, [32]byte(gatePub), [32]byte(srcPub)) == nil {
		t.Fatal("duplicate acknowledgement accepted")
	}
	if persistACPCommitOutcome(filepath.Join(dir, "absent"), floor, ack, proof, [32]byte(gatePub), [32]byte(srcPub)) == nil {
		t.Fatal("missing storage accepted")
	}
	wrong := body.ACP.Owner
	wrong[0] ^= 1
	if _, err = VerifyRoadmapACPCommitReceipt(raw, [32]byte(gatePub), wrong, req.Previous, body.Successor, 1, sha256.Sum256(req.Proof[:]), uint64(now)); err == nil {
		t.Fatal("wrong owner accepted")
	}
	if err = os.WriteFile(filepath.Join(floor, "2"), make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readACPCommitOutcome(dir, floor, proof, [32]byte(gatePub), [32]byte(srcPub)); err == nil {
		t.Fatal("changed floor accepted")
	}
}

// A public-only fresh verifier must bind the complete signed latest checkpoint
// and exact known source outcome. Absence is unconfirmed, never authority.
func TestSplitMultiACPColdCommitRecovery(t *testing.T) {
	gatePub, gateKey, _ := ed25519.GenerateKey(nil)
	srcPub, srcKey, _ := ed25519.GenerateKey(nil)
	defer clear(gateKey)
	defer clear(srcKey)
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	now := time.Now().Unix()
	installation := randomFixtureID()
	scope := (ingressPolicy{}).routeScope()
	req := func(label string) renewalLabRequest {
		return renewalLabRequest{Installation: installation, Device: h(label + "leaf"), Proof: h(label + "proof"), Binding: h(label + "binding"), Service: scope.service, Session: randomFixtureID(), Channel: randomFixtureID(), Previous: h(label + "prior"), Request: randomFixtureID(), Generation: 1, Seconds: 15}
	}
	d1 := acpSuccessorDecision{Request: req("a"), Owner: h("aowner"), Successor: h("anext"), Generation: 2, Revision: 2, IssuedAt: uint64(now), Deadline: now + 15}
	d2 := acpSuccessorDecision{Request: req("b"), Owner: h("bowner"), Successor: h("bnext"), Generation: 2, Revision: 3, IssuedAt: uint64(now), Deadline: now + 15}
	pinFor := func(d acpSuccessorDecision) coldRenewalPin {
		return coldRenewalPin{Admission: coldAdmission{Owner: d.Owner, Leaf: d.Request.Device, Proof: d.Request.Proof, Digest: d.Successor, Expires: d.Deadline}, Generation: d.Generation}
	}
	pins := []coldRenewalPin{pinFor(d1), pinFor(d2)}
	sort.Slice(pins, func(i, j int) bool { return bytes.Compare(pins[i].Admission.Owner[:], pins[j].Admission.Owner[:]) < 0 })
	b := coldCheckpointBody{Installation: installation, Operator: h("operator"), ReceiptPin: [32]byte(gatePub), Issuer: h("issuer"), Policy: h("policy"), Scope: coldScopeDigest(scope), Revision: 3, Snapshot: h("marker3"), Renewable: true, Renewals: []acpSuccessorDecision{d1, d2}, RenewalPins: pins, Retired: coldDigests(map[[32]byte]bool{d1.Request.Previous: true, d2.Request.Previous: true}), Current: coldDigests(map[[32]byte]bool{d1.Successor: true, d2.Successor: true})}
	msg, _ := coldSigningBytes(b)
	raw, _ := json.Marshal(coldCheckpoint{Body: b, Signature: [64]byte(ed25519.Sign(gateKey, msg))})
	anchor := coldPinFor(b, raw)
	dir, floor, commits := ownedWirepeerTestDir(t), ownedWirepeerTestDir(t), ownedWirepeerTestDir(t)
	if e := writeColdCheckpoint(dir, raw); e != nil {
		t.Fatal(e)
	}
	for i := 1; i <= 3; i++ {
		v := h(fmt.Sprintf("marker%d", i))
		if e := os.WriteFile(filepath.Join(floor, strconv.Itoa(i)), v[:], 0600); e != nil {
			t.Fatal(e)
		}
	}
	makeAck := func(d acpSuccessorDecision, revision uint64, checkpoint [32]byte) RoadmapACPCommitOutcome {
		rb := renewalLabReceiptBody{Request: d.Request, Successor: d.Successor, Generation: d.Generation, Revision: d.Revision, AcceptedAt: now, Deadline: d.Deadline, ACP: &acpRenewalReceiptContext{Owner: d.Owner, Snapshot: h(fmt.Sprintf("marker%d", d.Revision)), IssuedAt: d.IssuedAt, Checkpoint: &checkpoint}}
		m, _ := renewalLabSigningBytes(renewalLabReceiptDomain, rb)
		pr := RoadmapACPCommitProof{Body: rb, GatewaySignature: [64]byte(ed25519.Sign(gateKey, m)), ReceiptDigest: h(fmt.Sprintf("receipt%d", d.Revision))}
		a, e := SignRoadmapACPCommitOutcome(pr, revision, srcKey)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	a1 := makeAck(d1, 7, h("prior checkpoint"))
	a2 := makeAck(d2, 8, anchor.Checkpoint)
	if e := persistACPCommitOutcome(commits, floor, a1, a1.Proof, [32]byte(gatePub), [32]byte(srcPub)); e != nil {
		t.Fatal(e)
	}
	ctx := RoadmapACPCommitRecoveryContext{Anchor: anchor, SourcePin: [32]byte(srcPub), Capacity: 2, Service: scope.service, CheckpointDir: dir, FloorDir: floor, OutcomeDir: commits}
	verify := func(r RoadmapACPCommitRecoveryContext, wantSecond bool) {
		got, e := VerifyRoadmapACPCommitRecovery(r)
		if e != nil || len(got) != 2 || got[0].Decision != d1 || got[0].SourceRevision != 7 || got[0].ReceiptDigest != a1.Proof.ReceiptDigest || got[1].Decision != d2 || (got[1].SourceRevision != 0) != wantSecond {
			t.Fatal("incorrect source commitment classification", e)
		}
	}
	deny := func(r RoadmapACPCommitRecoveryContext) {
		if _, e := VerifyRoadmapACPCommitRecovery(r); e == nil {
			t.Fatal("invalid recovery evidence accepted")
		}
	}
	verify(ctx, false)
	if _, e := VerifyRoadmapACPCommittedDecision(ctx, d2); e == nil {
		t.Fatal("missing ACK treated as committed")
	}
	bad := ctx
	bad.SourcePin[0] ^= 1
	deny(bad)
	bad = ctx
	bad.Anchor.Checkpoint[0] ^= 1
	deny(bad)
	bad = ctx
	bad.Anchor.Revision--
	deny(bad)
	if e := persistACPCommitOutcome(commits, floor, a2, a2.Proof, [32]byte(gatePub), [32]byte(srcPub)); e != nil {
		t.Fatal(e)
	}
	verify(ctx, true)
	path := acpCommitPath(commits, 3)
	write := func(a RoadmapACPCommitOutcome) {
		r, _ := json.Marshal(a)
		if e := os.WriteFile(path, r, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(a1)
	deny(ctx) // signed cross-client / wrong revision
	altered := a2
	altered.Proof.ReceiptDigest[0] ^= 1
	write(altered)
	deny(ctx)
	write(makeAck(d2, 6, anchor.Checkpoint))
	deny(ctx) // signed but decreasing source CAS
	write(makeAck(d2, 8, h("wrong latest checkpoint")))
	deny(ctx)
	if e := os.WriteFile(path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
	write(a2)
	verify(ctx, true)
	extra := acpCommitPath(commits, 1)
	extraRaw, _ := json.Marshal(a1)
	if e := os.WriteFile(extra, extraRaw, 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
	if e := os.Remove(extra); e != nil {
		t.Fatal(e)
	}
	advanced := filepath.Join(floor, "4")
	sum := h("advanced floor")
	if e := os.WriteFile(advanced, sum[:], 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
	if e := os.Remove(advanced); e != nil {
		t.Fatal(e)
	}
	verify(ctx, true)
	wrong := h("wrong historical marker")
	if e := os.WriteFile(filepath.Join(floor, "2"), wrong[:], 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
}

func TestSplitMultiACPSourceWithdrawalOutcome(t *testing.T) {
	gatePub, gateKey, _ := ed25519.GenerateKey(nil)
	srcPub, srcKey, _ := ed25519.GenerateKey(nil)
	defer clear(gateKey)
	defer clear(srcKey)
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	now := time.Now().Unix()
	d := acpSuccessorDecision{Request: renewalLabRequest{Installation: randomFixtureID(), Device: h("leaf"), Proof: h("proof"), Binding: h("binding"), Service: "service.example", Session: randomFixtureID(), Channel: randomFixtureID(), Previous: h("prior"), Request: randomFixtureID(), Generation: 1, Seconds: 15}, Owner: h("owner"), Successor: h("successor"), Generation: 2, Revision: 2, IssuedAt: uint64(now), Deadline: now + 15}
	b := acpLineageWithdrawalBody{Decision: d, Revision: 3, Snapshot: h("withdrawal floor")}
	msg, _ := renewalLabSigningBytes(acpLineageWithdrawalDomain, b)
	receipt := acpLineageWithdrawalReceipt{Body: b, Signature: [64]byte(ed25519.Sign(gateKey, msg))}
	if _, e := SignRoadmapACPSourceWithdrawalOutcome(receipt, 9, uint64(now+14), "committed", "expired_allowed", srcKey); e == nil {
		t.Fatal("early source resolution signed")
	}
	a, e := SignRoadmapACPSourceWithdrawalOutcome(receipt, 9, uint64(now+15), "committed", "expired_allowed", srcKey)
	if e != nil {
		t.Fatal(e)
	}
	dir := ownedWirepeerTestDir(t)
	gp, sp := [32]byte(gatePub), [32]byte(srcPub)
	if e = PersistRoadmapACPSourceWithdrawalOutcome(dir, a, receipt, gp, sp); e != nil {
		t.Fatal(e)
	}
	if got, e := ReadRoadmapACPSourceWithdrawalOutcome(dir, receipt, gp, sp); e != nil || got != a {
		t.Fatal("source outcome readback failed", e)
	}
	if _, e = ReadRoadmapACPSourceWithdrawalOutcome(dir, receipt, gp, gp); e == nil {
		t.Fatal("gateway source role confusion")
	}
	wrong := receipt
	wrong.Body.Decision.Owner[0] ^= 1
	if _, e = ReadRoadmapACPSourceWithdrawalOutcome(dir, wrong, gp, sp); e == nil {
		t.Fatal("cross-owner outcome")
	}
	bad := a
	bad.Lineage = "prepared"
	if verifyACPSourceWithdrawalOutcome(bad, receipt, gp, sp) == nil {
		t.Fatal("unsigned lineage change")
	}
	bad = a
	bad.Disposition = "terminal"
	if verifyACPSourceWithdrawalOutcome(bad, receipt, gp, sp) == nil {
		t.Fatal("unsigned disposition change")
	}
	if e = PersistRoadmapACPSourceWithdrawalOutcome(dir, a, receipt, gp, sp); e == nil {
		t.Fatal("duplicate source outcome")
	}
	terminal, e := SignRoadmapACPSourceWithdrawalOutcome(receipt, 10, uint64(now), "prepared", "terminal", srcKey)
	if e != nil || verifyACPSourceWithdrawalOutcome(terminal, receipt, gp, sp) != nil {
		t.Fatal("explicit terminal source proof rejected", e)
	}
	if e = PersistRoadmapACPSourceWithdrawalOutcome(filepath.Join(dir, "absent"), a, receipt, gp, sp); e == nil {
		t.Fatal("missing source outcome storage accepted")
	}
}

// The terminal source outcome must be tied to the *current* independently
// pinned gateway state, not merely a valid old pair/ACK on disk.
func TestSplitMultiACPWithdrawalCurrentRecovery(t *testing.T) {
	gp, gk, _ := ed25519.GenerateKey(nil)
	sp, sk, _ := ed25519.GenerateKey(nil)
	defer clear(gk)
	defer clear(sk)
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	now := time.Now().Unix()
	installation := randomFixtureID()
	scope := (ingressPolicy{}).routeScope()
	req := func(label string) renewalLabRequest {
		return renewalLabRequest{Installation: installation, Device: h(label + "leaf"), Proof: h(label + "proof"), Binding: h(label + "binding"), Service: scope.service, Session: randomFixtureID(), Channel: randomFixtureID(), Previous: h(label + "prior"), Request: randomFixtureID(), Generation: 1, Seconds: 15}
	}
	d := acpSuccessorDecision{Request: req("a"), Owner: h("aowner"), Successor: h("anext"), Generation: 2, Revision: 2, IssuedAt: uint64(now), Deadline: now + 15}
	other := acpSuccessorDecision{Request: req("b"), Owner: h("bowner"), Successor: h("bnext"), Generation: 2, Revision: 4, IssuedAt: uint64(now), Deadline: now + 15}
	retired := map[[32]byte]bool{d.Request.Previous: true, d.Successor: true, other.Request.Previous: true}
	body := coldCheckpointBody{Installation: installation, Operator: h("operator"), ReceiptPin: [32]byte(gp), Issuer: h("issuer"), Policy: h("policy"), Scope: coldScopeDigest(scope), Revision: 4, Snapshot: h("marker4"), Renewable: true, Renewals: []acpSuccessorDecision{d, other}, Retired: coldDigests(retired), Current: coldDigests(map[[32]byte]bool{other.Successor: true}), RenewalPins: []coldRenewalPin{{Admission: coldAdmission{Owner: other.Owner, Leaf: other.Request.Device, Proof: other.Request.Proof, Digest: other.Successor, Expires: other.Deadline}, Generation: 2}}}
	dir, floor, commits, pairs, withdrawals := ownedWirepeerTestDir(t), ownedWirepeerTestDir(t), ownedWirepeerTestDir(t), ownedWirepeerTestDir(t), ownedWirepeerTestDir(t)
	save := func(b coldCheckpointBody) coldRestartPin {
		msg, _ := coldSigningBytes(b)
		raw, _ := json.Marshal(coldCheckpoint{Body: b, Signature: [64]byte(ed25519.Sign(gk, msg))})
		if e := writeColdCheckpoint(dir, raw); e != nil {
			t.Fatal(e)
		}
		return coldPinFor(b, raw)
	}
	anchor := save(body)
	for i := 1; i <= 4; i++ {
		v := h(fmt.Sprintf("marker%d", i))
		if e := os.WriteFile(filepath.Join(floor, strconv.Itoa(i)), v[:], 0600); e != nil {
			t.Fatal(e)
		}
	}
	wb := acpLineageWithdrawalBody{Decision: d, Revision: 3, Snapshot: h("marker3")}
	msg, _ := renewalLabSigningBytes(acpLineageWithdrawalDomain, wb)
	receipt := acpLineageWithdrawalReceipt{Body: wb, Signature: [64]byte(ed25519.Sign(gk, msg))}
	if e := persistACPLineageWithdrawal(pairs, receipt, 2); e != nil {
		t.Fatal(e)
	}
	m := anchor.Checkpoint
	rb := renewalLabReceiptBody{Request: other.Request, Successor: other.Successor, Generation: other.Generation, Revision: other.Revision, AcceptedAt: now, Deadline: other.Deadline, ACP: &acpRenewalReceiptContext{Owner: other.Owner, Snapshot: anchor.Snapshot, IssuedAt: other.IssuedAt, Checkpoint: &m}}
	msg, _ = renewalLabSigningBytes(renewalLabReceiptDomain, rb)
	proof := RoadmapACPCommitProof{Body: rb, GatewaySignature: [64]byte(ed25519.Sign(gk, msg)), ReceiptDigest: h("other receipt")}
	ack, e := SignRoadmapACPCommitOutcome(proof, 10, sk)
	if e != nil {
		t.Fatal(e)
	}
	if e = persistACPCommitOutcome(commits, floor, ack, proof, [32]byte(gp), [32]byte(sp)); e != nil {
		t.Fatal(e)
	}
	ctx := RoadmapACPWithdrawalRecoveryContext{Commit: RoadmapACPCommitRecoveryContext{Anchor: anchor, SourcePin: [32]byte(sp), Capacity: 2, Service: scope.service, CheckpointDir: dir, FloorDir: floor, OutcomeDir: commits}, ReceiptDir: pairs, SourceWithdrawalDir: withdrawals, Receipt: receipt, SourceHeadRevision: 12, Expected: RoadmapACPWithdrawalExpectation{SourceRevision: 12, ResolvedAt: uint64(now + 15), Lineage: "committed", Disposition: "expired_allowed"}}
	deny := func(r RoadmapACPWithdrawalRecoveryContext) {
		if _, e := VerifyRoadmapACPWithdrawalRecovery(r); e == nil {
			t.Fatal("invalid terminal proof accepted")
		}
	}
	deny(ctx) // no signed source disposition yet
	outcome, e := SignRoadmapACPSourceWithdrawalOutcome(receipt, 12, uint64(now+15), "committed", "expired_allowed", sk)
	if e != nil {
		t.Fatal(e)
	}
	if e = PersistRoadmapACPSourceWithdrawalOutcome(withdrawals, outcome, receipt, [32]byte(gp), [32]byte(sp)); e != nil {
		t.Fatal(e)
	}
	ok := func(r RoadmapACPWithdrawalRecoveryContext) {
		got, e := VerifyRoadmapACPWithdrawalRecovery(r)
		if e != nil || got != outcome {
			t.Fatal("current terminal evidence rejected", e)
		}
	}
	ok(ctx)
	bad := ctx
	bad.Commit.SourcePin[0] ^= 1
	deny(bad)
	bad = ctx
	bad.Commit.Anchor.Checkpoint[0] ^= 1
	deny(bad)
	bad = ctx
	bad.Receipt.Body.Decision.Owner[0] ^= 1
	deny(bad)
	bad = ctx
	bad.Expected.SourceRevision--
	deny(bad)
	bad = ctx
	bad.SourceHeadRevision = 9
	deny(bad)
	bad = ctx
	bad.Expected.Disposition = "terminal"
	deny(bad)
	path := acpCommitPath(withdrawals, receipt.Body.Revision)
	old, _ := os.ReadFile(path)
	if e = os.WriteFile(path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
	if e = os.WriteFile(path, old, 0600); e != nil {
		t.Fatal(e)
	}
	// A terminal resolution may precede a sibling's later source CAS, but
	// the independently observed source head must cover that sibling. A
	// signed outcome must not reuse another source CAS revision.
	terminal, e := SignRoadmapACPSourceWithdrawalOutcome(receipt, 9, uint64(now), "prepared", "terminal", sk)
	if e != nil {
		t.Fatal(e)
	}
	terminalRaw, _ := json.Marshal(terminal)
	if e = os.WriteFile(path, terminalRaw, 0600); e != nil {
		t.Fatal(e)
	}
	terminalCtx := ctx
	terminalCtx.Expected = RoadmapACPWithdrawalExpectation{SourceRevision: 9, ResolvedAt: uint64(now), Lineage: "prepared", Disposition: "terminal"}
	terminalCtx.SourceHeadRevision = 10
	if got, e := VerifyRoadmapACPWithdrawalRecovery(terminalCtx); e != nil || got != terminal {
		t.Fatal("valid older explicit terminal rejected", e)
	}
	bad = terminalCtx
	bad.SourceHeadRevision = 9
	deny(bad)
	collision, e := SignRoadmapACPSourceWithdrawalOutcome(receipt, 10, uint64(now), "prepared", "terminal", sk)
	if e != nil {
		t.Fatal(e)
	}
	collisionRaw, _ := json.Marshal(collision)
	if e = os.WriteFile(path, collisionRaw, 0600); e != nil {
		t.Fatal(e)
	}
	bad = terminalCtx
	bad.Expected.SourceRevision = 10
	deny(bad)
	if e = os.WriteFile(path, old, 0600); e != nil {
		t.Fatal(e)
	}
	wrong := h("wrong withdrawal marker")
	if e = os.WriteFile(filepath.Join(floor, "3"), wrong[:], 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
	sum := h("marker3")
	if e = os.WriteFile(filepath.Join(floor, "3"), sum[:], 0600); e != nil {
		t.Fatal(e)
	}
	ok(ctx)
	// A subsequent valid gateway checkpoint that includes the target owner as
	// current must not accept historical withdrawal as a pruning proof.
	live := body
	live.Revision = 5
	live.Snapshot = h("marker5")
	live.Retired = coldDigests(map[[32]byte]bool{d.Request.Previous: true, other.Request.Previous: true})
	live.Current = coldDigests(map[[32]byte]bool{d.Successor: true, other.Successor: true})
	live.RenewalPins = append(append([]coldRenewalPin(nil), body.RenewalPins...), coldRenewalPin{Admission: coldAdmission{Owner: d.Owner, Leaf: d.Request.Device, Proof: d.Request.Proof, Digest: d.Successor, Expires: d.Deadline}, Generation: 2})
	sort.Slice(live.RenewalPins, func(i, j int) bool {
		return bytes.Compare(live.RenewalPins[i].Admission.Owner[:], live.RenewalPins[j].Admission.Owner[:]) < 0
	})
	fresh := save(live)
	sum = h("marker5")
	if e = os.WriteFile(filepath.Join(floor, "5"), sum[:], 0600); e != nil {
		t.Fatal(e)
	}
	deny(ctx)
	bad = ctx
	bad.Commit.Anchor = fresh
	deny(bad)
}
func TestSplitMultiACPActiveHistoryRecovery(t *testing.T) {
	gatePub, gateKey, _ := ed25519.GenerateKey(nil)
	srcPub, srcKey, _ := ed25519.GenerateKey(nil)
	defer clear(gateKey)
	defer clear(srcKey)
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	installation := randomFixtureID()
	scope := (ingressPolicy{}).routeScope()
	now := int64(1000)
	req := renewalLabRequest{Installation: installation, Device: h("leaf"), Proof: h("proof"), Binding: h("binding"), Service: scope.service, Session: randomFixtureID(), Channel: randomFixtureID(), Previous: h("initial"), Request: randomFixtureID(), Generation: 1, Seconds: 15}
	d1 := acpSuccessorDecision{Request: req, Owner: h("owner"), Successor: h("next1"), Generation: 2, Revision: 2, IssuedAt: uint64(now), Deadline: now + 15}
	next := func(d acpSuccessorDecision, n int, delay int64) acpSuccessorDecision {
		r := d.Request
		r.Previous, r.Generation, r.Request = d.Successor, d.Generation, randomFixtureID()
		return acpSuccessorDecision{Request: r, Owner: d.Owner, Successor: h(fmt.Sprintf("next%d", n)), Generation: d.Generation + 1, Revision: uint64(n + 1), IssuedAt: d.IssuedAt + uint64(delay), Deadline: d.Deadline + delay}
	}
	d2 := next(d1, 2, 5)
	d3 := next(d2, 3, 5)
	other := coldRenewalPin{Admission: coldAdmission{Owner: h("sibling"), Leaf: h("otherleaf"), Proof: h("otherproof"), Digest: h("othercurrent"), Expires: now + 50}, Generation: 1}
	owner := coldRenewalPin{Admission: coldAdmission{Owner: d3.Owner, Leaf: d3.Request.Device, Proof: d3.Request.Proof, Digest: d3.Successor, Expires: d3.Deadline}, Generation: d3.Generation}
	pins := []coldRenewalPin{owner, other}
	sort.Slice(pins, func(i, j int) bool { return bytes.Compare(pins[i].Admission.Owner[:], pins[j].Admission.Owner[:]) < 0 })
	body := coldCheckpointBody{Installation: installation, Operator: h("operator"), ReceiptPin: [32]byte(gatePub), Issuer: h("issuer"), Policy: h("policy"), Scope: coldScopeDigest(scope), Revision: 4, Snapshot: h("marker4"), Renewable: true, Renewals: []acpSuccessorDecision{d1, d2, d3}, RenewalPins: pins, Retired: coldDigests(map[[32]byte]bool{d1.Request.Previous: true, d1.Successor: true, d2.Successor: true}), Current: coldDigests(map[[32]byte]bool{d3.Successor: true, other.Admission.Digest: true})}
	dir, floor, commits := ownedWirepeerTestDir(t), ownedWirepeerTestDir(t), ownedWirepeerTestDir(t)
	for i := 1; i <= 4; i++ {
		v := h(fmt.Sprintf("marker%d", i))
		if e := os.WriteFile(filepath.Join(floor, strconv.Itoa(i)), v[:], 0600); e != nil {
			t.Fatal(e)
		}
	}
	save := func(b coldCheckpointBody) coldRestartPin {
		msg, _ := coldSigningBytes(b)
		raw, _ := json.Marshal(coldCheckpoint{Body: b, Signature: [64]byte(ed25519.Sign(gateKey, msg))})
		if e := writeColdCheckpoint(dir, raw); e != nil {
			t.Fatal(e)
		}
		return coldPinFor(b, raw)
	}
	anchor := save(body)
	makeAck := func(d acpSuccessorDecision, rev uint64, cp [32]byte) RoadmapACPCommitOutcome {
		rb := renewalLabReceiptBody{Request: d.Request, Successor: d.Successor, Generation: d.Generation, Revision: d.Revision, AcceptedAt: int64(d.IssuedAt), Deadline: d.Deadline, ACP: &acpRenewalReceiptContext{Owner: d.Owner, Snapshot: h(fmt.Sprintf("marker%d", d.Revision)), IssuedAt: d.IssuedAt, Checkpoint: &cp}}
		msg, _ := renewalLabSigningBytes(renewalLabReceiptDomain, rb)
		p := RoadmapACPCommitProof{Body: rb, GatewaySignature: [64]byte(ed25519.Sign(gateKey, msg)), ReceiptDigest: h(fmt.Sprintf("receipt%d", d.Revision))}
		a, e := SignRoadmapACPCommitOutcome(p, rev, srcKey)
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	a1, a2, a3 := makeAck(d1, 10, h("cp2")), makeAck(d2, 11, h("cp3")), makeAck(d3, 12, anchor.Checkpoint)
	write := func(rev uint64, a RoadmapACPCommitOutcome) {
		raw, _ := json.Marshal(a)
		if e := os.WriteFile(acpCommitPath(commits, rev), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	write(2, a1)
	write(3, a2)
	write(4, a3)
	ctx := RoadmapACPActiveHistoryContext{Commit: RoadmapACPCommitRecoveryContext{Anchor: anchor, SourcePin: [32]byte(srcPub), Capacity: 2, Service: scope.service, CheckpointDir: dir, FloorDir: floor, OutcomeDir: commits}, Expected: d2, SourceHeadRevision: 12}
	ok := func(c RoadmapACPActiveHistoryContext) {
		got, e := VerifyRoadmapACPActiveHistory(c)
		if e != nil || got.Retired != d2 || got.Current != d3 || got.PriorDeadline != d1.Deadline || got.ExpiryFloor != d2.Deadline || got.CurrentSourceRevision != 12 {
			t.Fatal("incorrect active history", e)
		}
	}
	deny := func(name string, c RoadmapACPActiveHistoryContext) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			if _, e := VerifyRoadmapACPActiveHistory(c); e == nil {
				t.Fatal("unsafe history accepted")
			}
		})
	}
	ok(ctx)
	bad := ctx
	bad.Expected = d3
	deny("current digest", bad)
	bad = ctx
	bad.Expected = d1
	deny("unproven initial prior expiry", bad)
	bad = ctx
	bad.Expected.Owner = other.Admission.Owner
	deny("cross owner", bad)
	bad = ctx
	bad.SourceHeadRevision = 11
	deny("stale source head", bad)
	bad = ctx
	bad.Commit.SourcePin[0] ^= 1
	deny("wrong source pin", bad)
	bad = ctx
	bad.Commit.Anchor.Checkpoint[0] ^= 1
	deny("wrong checkpoint pin", bad)
	for i, a := range []RoadmapACPCommitOutcome{a1, a2, a3} {
		rev := uint64(i + 2)
		if e := os.Remove(acpCommitPath(commits, rev)); e != nil {
			t.Fatal(e)
		}
		deny(fmt.Sprintf("missing ack %d", rev), ctx)
		write(rev, a)
	}
	write(3, a1)
	deny("cross decision ack", ctx)
	write(3, a2)
	altered := a2
	altered.Proof.ReceiptDigest[0] ^= 1
	write(3, altered)
	deny("altered ack", ctx)
	write(3, a2)
	// Correctly signed but incomplete chain cannot satisfy verification.
	gap := body
	gap.Renewals = []acpSuccessorDecision{d1, d3}
	bad = ctx
	bad.Commit.Anchor = save(gap)
	deny("generation gap", bad)
	// Correctly signed but deadline goes backwards; cannot derive safe expiry.
	back := body
	decreasing := d2
	decreasing.Deadline = d1.Deadline - 1
	back.Renewals = []acpSuccessorDecision{d1, decreasing, d3}
	bad = ctx
	bad.Expected = decreasing
	bad.Commit.Anchor = save(back)
	write(3, makeAck(decreasing, 11, h("cp3")))
	write(4, makeAck(d3, 12, bad.Commit.Anchor.Checkpoint))
	deny("decreasing deadline", bad)
	write(3, a2)
	write(4, a3)
	if save(body) != anchor {
		t.Fatal("checkpoint changed")
	}
	ok(ctx)
}
