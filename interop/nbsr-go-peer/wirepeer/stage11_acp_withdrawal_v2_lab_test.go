//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSplitMultiACPInterleavedWithdrawalV2(t *testing.T) {
	for _, target := range []int{0, 1} {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			now := time.Now()
			inst := randomFixtureID()
			reg, e := newSplitDeviceRegistry(inst, 4, 2)
			if e != nil {
				t.Fatal(e)
			}
			pub, op, _ := ed25519.GenerateKey(nil)
			issuer, key, _ := ed25519.GenerateKey(nil)
			scope := (ingressPolicy{}).routeScope()
			g := &liveLabGate{installation: inst, operator: pub, floor: ownedWirepeerTestDir(t), capacity: 4, commissioned: &scope}
			a := &splitMultiAuthority{registry: reg, gate: g, operator: op, issuer: key, grants: map[string]*splitMultiAuthorization{}, capabilities: map[string][32]byte{}, renewal: &renewalLabState{leases: map[string]*renewalLabLease{}, entitlements: map[string]int64{}, usedGrants: map[[32]byte]bool{}, lastUnix: now.Unix()}}
			g.renewal = a
			pin, e := g.enableWithdrawalReceipts()
			if e != nil {
				t.Fatal(e)
			}
			policy := sha256.Sum256([]byte("stage11-ingress-policy"))
			a.acpRenewal = &acpRenewalLab{issuer: issuer, pin: pin, policy: policy, candidates: map[[32]byte]acpRenewalCandidate{}}
			journal := ownedWirepeerTestDir(t)
			if e = g.enableRenewableColdJournal(journal, [32]byte(issuer), policy); e != nil {
				t.Fatal(e)
			}
			if e = g.enableACPWithdrawalV2(); e != nil {
				t.Fatal(e)
			}
			labels := make([]string, 4)
			bindings := make([]liveBinding, 4)
			leases := make([]*renewalLabLease, 4)
			for i := range labels {
				b := splitMultiBinding(t, now.Add(30*time.Second).Unix())
				owner := sha256.Sum256([]byte(fmt.Sprintf("v2-owner-%d", i)))
				b.ACPOwner = &owner
				labels[i] = fmt.Sprintf("%x", owner)
				old, _, e := issueIngressWithFixtureSigner(uint64(now.Unix()), b.Proof[:], 30, key)
				if e != nil {
					t.Fatal(e)
				}
				b.Digest = old.digest
				bindings[i] = b
				a.grants[labels[i]] = &splitMultiAuthorization{binding: b}
				reg.rows[labels[i]] = &splitDeviceRow{label: labels[i], fingerprint: sha256.Sum256(b.Leaf), state: "granted"}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				lease := &renewalLabLease{ctx: ctx, cancel: cancel, original: b.Digest, current: b.Digest, device: sha256.Sum256(b.Leaf), proof: b.Proof, binding: sha256.Sum256([]byte(labels[i])), session: randomFixtureID(), channel: randomFixtureID(), generation: 1, deadline: b.Expires, hard: now.Add(time.Minute * 3).Unix()}
				leases[i] = lease
				a.renewal.leases[labels[i]] = lease
				a.renewal.entitlements[labels[i]] = lease.hard
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			if e = a.applyChangeLocked(now, map[string]bool{}, nil); e != nil {
				t.Fatal(e)
			}
			old := bindings[target]
			l := leases[target]
			successor, wire, e := issueIngressWithFixtureSigner(uint64(now.Unix()), old.Proof[:], 45, key)
			if e != nil {
				t.Fatal(e)
			}
			req := renewalLabRequest{Installation: inst, Device: l.device, Proof: l.proof, Binding: l.binding, Service: scope.service, Session: l.session, Channel: l.channel, Previous: l.current, Request: randomFixtureID(), Generation: 1, Seconds: 45}
			body := renewalLabReceiptBody{Request: req, Successor: successor.digest, Generation: 2, Revision: a.revision + 1, AcceptedAt: now.Unix(), Deadline: now.Add(45 * time.Second).Unix(), ACP: &acpRenewalReceiptContext{Owner: *old.ACPOwner, IssuedAt: uint64(now.Unix())}}
			if e = g.prepareACPSuccessorReceipt(body, l); e != nil {
				t.Fatal(e)
			}
			next := old
			next.Digest = body.Successor
			next.Expires = body.Deadline
			replacement := &splitMultiAuthorization{binding: next}
			if e = a.applyLocked(now, labels[target], replacement); e != nil {
				t.Fatal(e)
			}
			assertFenced := func() {
				t.Helper()
				if g.permits(next.Digest) || g.permits(old.Digest) {
					t.Fatal("pending or retired grant admitted")
				}
				if _, _, release, ok := g.authorize(t.Context(), next.Leaf); ok {
					release()
					t.Fatal("candidate fresh authorization succeeded")
				}
				if !g.permits(bindings[1-target].Digest) {
					t.Fatal("sibling admission affected")
				}
				expected := x509.NewCertPool()
				for i, b := range bindings {
					if i != target {
						cert, e := x509.ParseCertificate(b.Leaf)
						if e != nil {
							t.Fatal(e)
						}
						expected.AddCert(cert)
					}
				}
				if !g.pool().Equal(expected) {
					t.Fatal("pending candidate included in TLS trust pool")
				}
			}
			// The actual signed apply has installed a provisional successor, not
			// activated access. The fence must exist before any receipt is signed.
			assertFenced()
			raw, e := g.signAppliedACPSuccessor(body, wire)
			if e != nil {
				t.Fatal(e)
			}
			assertFenced()
			proof, e := VerifyRoadmapACPCommitReceipt(raw, [32]byte(pin), *old.ACPOwner, old.Digest, next.Digest, 1, sha256.Sum256(old.Proof[:]), uint64(time.Now().Unix()))
			if e != nil {
				t.Fatal(e)
			}
			if e = g.captureACPWithdrawalV2(proof); e != nil {
				t.Fatal(e)
			}
			assertFenced()
			if e = g.captureACPWithdrawalV2(proof); e == nil {
				t.Fatal("duplicate pending accepted")
			}
			a.grants[labels[target]] = replacement
			// An unrelated third device is actually removed via a new signed policy
			// revision. The sibling (1-target) remains authorized and alive.
			if _, e = a.revokeLocked(time.Now(), labels[2]); e != nil {
				t.Fatal(e)
			}
			if g.permits(next.Digest) || !g.permits(bindings[1-target].Digest) {
				t.Fatal("sibling signed revision removed candidate fence")
			}
			if _, e = g.storeACPWithdrawalV2(*old.ACPOwner, ownedWirepeerTestDir(t)); e == nil {
				t.Fatal("signed while target still pinned")
			}
			if _, e = a.revokeLocked(time.Now(), labels[target]); e != nil {
				t.Fatal(e)
			}
			terminal, e := g.coldPin()
			if e != nil {
				t.Fatal(e)
			}
			terminalDir := ownedWirepeerTestDir(t)
			if _, e := g.storeACPWithdrawalV2(*old.ACPOwner, filepath.Join(terminalDir, "absent")); e == nil {
				t.Fatal("unavailable receipt store returned success")
			}
			receipt, e := g.storeACPWithdrawalV2(*old.ACPOwner, terminalDir)
			if e != nil {
				t.Fatal(e)
			}
			if terminal.Revision != body.Revision+2 {
				t.Fatal("did not interleave actual signed revision")
			}
			if e = verifyACPWithdrawalV2(receipt, proof, terminal, g.floor, journal, g.capacity, scope.service); e != nil {
				t.Fatal(e)
			}
			if leases[target].ctx.Err() == nil || g.permits(old.Digest) || g.permits(next.Digest) || leases[1-target].ctx.Err() != nil || !g.permits(bindings[1-target].Digest) {
				t.Fatal("selective terminal state changed")
			}
			if _, e = g.storeACPWithdrawalV2(*old.ACPOwner, terminalDir); e == nil {
				t.Fatal("terminal proof re-signed")
			}
			decision, _ := acpSuccessorDecisionFor(proof.Body)
			legacy := acpLineageWithdrawalReceipt{Body: acpLineageWithdrawalBody{Decision: decision, Revision: terminal.Revision, Snapshot: terminal.Snapshot}, Signature: receipt.Signature}
			if verifyACPLineageWithdrawal(legacy, decision, pin) == nil {
				t.Fatal("v1 accepted interleaved v2")
			}
			bad := receipt
			bad.Signature[0] ^= 1
			if verifyACPWithdrawalV2(bad, proof, terminal, g.floor, journal, g.capacity, scope.service) == nil {
				t.Fatal("tampered v2 accepted")
			}
			wrong := terminal
			wrong.Snapshot[0] ^= 1
			if verifyACPWithdrawalV2(receipt, proof, wrong, g.floor, journal, g.capacity, scope.service) == nil {
				t.Fatal("wrong independently pinned terminal accepted")
			}
			// A fourth owner changes policy after terminal publication. The
			// independently held latest pin plus exact historical markers establish
			// the earlier terminal proof without reading obsolete checkpoint bytes.
			if _, e = a.revokeLocked(time.Now(), labels[3]); e != nil {
				t.Fatal(e)
			}
			latest, e := g.coldPin()
			if e != nil {
				t.Fatal(e)
			}
			if latest.Revision != terminal.Revision+1 || !g.permits(bindings[1-target].Digest) {
				t.Fatal("sibling state after terminal changed")
			}
			reopened, e := readACPWithdrawalV2(terminalDir, proof, latest, g.floor, journal, g.capacity, scope.service)
			if e != nil || !acpWithdrawalV2ProofMatches(reopened.Body.Applied, proof) {
				t.Fatal("historical terminal proof did not reopen", e)
			}
			if verifyACPWithdrawalV2(receipt, proof, terminal, g.floor, journal, g.capacity, scope.service) == nil {
				t.Fatal("stale terminal pin accepted as latest")
			}
			foreign := proof
			foreign.ReceiptDigest[0] ^= 1
			if verifyACPWithdrawalV2(receipt, foreign, latest, g.floor, journal, g.capacity, scope.service) == nil {
				t.Fatal("different expected apply proof accepted")
			}
			terminalMarker := filepath.Join(g.floor, fmt.Sprint(terminal.Revision))
			marker, e := os.ReadFile(terminalMarker)
			if e != nil {
				t.Fatal(e)
			}
			changedMarker := bytes.Clone(marker)
			changedMarker[0] ^= 1
			if e = os.WriteFile(terminalMarker, changedMarker, 0600); e != nil {
				t.Fatal(e)
			}
			if verifyACPWithdrawalV2(receipt, proof, latest, g.floor, journal, g.capacity, scope.service) == nil {
				t.Fatal("tampered terminal marker accepted")
			}
			if e = os.WriteFile(terminalMarker, marker, 0600); e != nil {
				t.Fatal(e)
			}
			path := acpWithdrawalV2Path(terminalDir, *old.ACPOwner)
			persisted, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			corrupted := bytes.Clone(persisted)
			corrupted[len(corrupted)/2] ^= 1
			if e = os.WriteFile(path, corrupted, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e = readACPWithdrawalV2(terminalDir, proof, latest, g.floor, journal, g.capacity, scope.service); e == nil {
				t.Fatal("corrupt durable receipt accepted")
			}
			if e = os.WriteFile(path, persisted, 0600); e != nil {
				t.Fatal(e)
			}
			// Tampering with the exact historical floor marker invalidates the proof.
			p := filepath.Join(g.floor, fmt.Sprint(body.Revision))
			before, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			corrupt := bytes.Clone(before)
			corrupt[0] ^= 1
			if e = os.WriteFile(p, corrupt, 0600); e != nil {
				t.Fatal(e)
			}
			if verifyACPWithdrawalV2(receipt, proof, latest, g.floor, journal, g.capacity, scope.service) == nil {
				t.Fatal("tampered historical apply marker accepted")
			}
		})
	}
}

func TestSplitMultiACPOutsideConfirmationV2(t *testing.T) {
	for _, mode := range []string{"accept", "revoke", "invalid", "expired", "cancelled", "store-failure"} {
		for _, target := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s/%d", mode, target), func(t *testing.T) {
				now := time.Now()
				inst := randomFixtureID()
				reg, e := newSplitDeviceRegistry(inst, 4, 2)
				if e != nil {
					t.Fatal(e)
				}
				pub, op, _ := ed25519.GenerateKey(nil)
				issuer, key, _ := ed25519.GenerateKey(nil)
				scope := (ingressPolicy{}).routeScope()
				g := &liveLabGate{installation: inst, operator: pub, floor: ownedWirepeerTestDir(t), capacity: 4, commissioned: &scope}
				a := &splitMultiAuthority{registry: reg, gate: g, operator: op, issuer: key, grants: map[string]*splitMultiAuthorization{}, capabilities: map[string][32]byte{}, renewal: &renewalLabState{leases: map[string]*renewalLabLease{}, entitlements: map[string]int64{}, usedGrants: map[[32]byte]bool{}, lastUnix: now.Unix()}}
				g.renewal = a
				pin, e := g.enableWithdrawalReceipts()
				if e != nil {
					t.Fatal(e)
				}
				policy := sha256.Sum256([]byte("stage11-ingress-policy"))
				a.acpRenewal = &acpRenewalLab{issuer: issuer, pin: pin, policy: policy, candidates: map[[32]byte]acpRenewalCandidate{}}
				journal := ownedWirepeerTestDir(t)
				if e = g.enableRenewableColdJournal(journal, [32]byte(issuer), policy); e != nil {
					t.Fatal(e)
				}
				if e = g.enableACPWithdrawalV2(); e != nil {
					t.Fatal(e)
				}
				labels := make([]string, 4)
				bindings := make([]liveBinding, 4)
				leases := make([]*renewalLabLease, 4)
				keys := make([]ed25519.PrivateKey, 4)
				for i := range labels {
					ttl := 30
					if mode == "expired" && i == target {
						ttl = 3
					}
					b := splitMultiBinding(t, now.Add(time.Duration(ttl)*time.Second).Unix())
					proof, private, e := ed25519.GenerateKey(nil)
					if e != nil {
						t.Fatal(e)
					}
					b.Proof = [32]byte(proof)
					keys[i] = private
					owner := sha256.Sum256([]byte(fmt.Sprintf("v2-owner-%d", i)))
					b.ACPOwner = &owner
					labels[i] = fmt.Sprintf("%x", owner)
					old, _, e := issueIngressWithFixtureSigner(uint64(now.Unix()), b.Proof[:], uint64(ttl), key)
					if e != nil {
						t.Fatal(e)
					}
					b.Digest = old.digest
					bindings[i] = b
					a.grants[labels[i]] = &splitMultiAuthorization{binding: b}
					reg.rows[labels[i]] = &splitDeviceRow{label: labels[i], fingerprint: sha256.Sum256(b.Leaf), state: "granted"}
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					lease := &renewalLabLease{ctx: ctx, cancel: cancel, original: b.Digest, current: b.Digest, device: sha256.Sum256(b.Leaf), proof: b.Proof, binding: sha256.Sum256([]byte(labels[i])), session: randomFixtureID(), channel: randomFixtureID(), generation: 1, usedRequests: make(map[[16]byte]bool), deadline: b.Expires, hard: now.Add(time.Minute * 3).Unix()}
					leases[i] = lease
					a.renewal.leases[labels[i]] = lease
					a.renewal.entitlements[labels[i]] = lease.hard
				}

				a.acpRenewal.pendingV2 = make(map[string]*acpPendingV2Confirmation, 4)
				a.acpRenewal.commitDir = ownedWirepeerTestDir(t)
				a.acpRenewal.withdrawalV2Dir = ownedWirepeerTestDir(t)
				source, sourceKey, e := ed25519.GenerateKey(nil)
				if e != nil {
					t.Fatal(e)
				}
				a.acpRenewal.sourcePin = [32]byte(source)
				if e = a.applyChangeLocked(now, map[string]bool{}, nil); e != nil {
					t.Fatal(e)
				}
				old, l := bindings[target], leases[target]
				succ, wire, e := issueIngressWithFixtureSigner(uint64(now.Unix()), old.Proof[:], 45, key)
				if e != nil {
					t.Fatal(e)
				}
				req := renewalLabRequest{Installation: inst, Device: l.device, Proof: l.proof, Binding: l.binding, Service: scope.service, Session: l.session, Channel: l.channel, Previous: l.current, Request: randomFixtureID(), Generation: 1, Seconds: 45}
				signed, e := signRenewalLabRequest(req, keys[target])
				if e != nil {
					t.Fatal(e)
				}
				a.acpRenewal.candidates[*old.ACPOwner] = acpRenewalCandidate{request: req, wire: wire}
				var actual RoadmapACPCommitProof
				called := false
				a.acpRenewal.confirmed = func(ctx context.Context, owner, previous, next [32]byte, generation uint64, raw []byte) (RoadmapACPCommitOutcome, error) {
					called = true
					if !a.mu.TryLock() {
						t.Error("source confirmation held mutation mutex")
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					a.mu.Unlock()
					if status := a.status(time.Now(), labels[target]); status.GrantExpires != l.deadline {
						t.Error("pending status extended old deadline")
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					if _, re := a.renewLab(l.device, signed); re == nil {
						t.Error("duplicate pending renewal accepted")
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					if !a.mu.TryLock() {
						t.Error("source confirmation held mutation mutex")
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					defer a.mu.Unlock()
					if !a.leaseLiveLocked(time.Now(), labels[target], l) || !a.leaseLiveLocked(time.Now(), labels[1-target], leases[1-target]) || g.permits(succ.digest) || g.permits(old.Digest) {
						t.Error("pending lease or candidate fence incorrect")
						return RoadmapACPCommitOutcome{}, errLiveLab
					}
					actual, e = VerifyRoadmapACPCommitReceipt(raw, [32]byte(pin), owner, previous, next, generation, sha256.Sum256(old.Proof[:]), uint64(time.Now().Unix()))
					if e != nil {
						return RoadmapACPCommitOutcome{}, e
					}
					if _, e = a.revokeLocked(time.Now(), labels[2]); e != nil {
						return RoadmapACPCommitOutcome{}, e
					}
					if mode == "expired" {
						a.mu.Unlock()
						<-ctx.Done()
						a.mu.Lock()
						if !a.expireLocked(time.Now()) || a.grants[labels[target]] != nil || l.ctx.Err() == nil {
							t.Error("old deadline not enforced")
							return RoadmapACPCommitOutcome{}, errLiveLab
						}
					}
					if mode == "cancelled" {
						l.cancel()
						delete(a.renewal.leases, labels[target])
					}
					if mode == "store-failure" {
						a.acpRenewal.commitDir = filepath.Join(a.acpRenewal.commitDir, "absent")
					}
					if mode == "revoke" {
						if _, e = a.revokeLocked(time.Now(), labels[target]); e != nil {
							return RoadmapACPCommitOutcome{}, e
						}
					}
					ack, e := SignRoadmapACPCommitOutcome(actual, 1, sourceKey)
					if mode == "invalid" {
						ack.Signature[0] ^= 1
					}
					return ack, e
				}
				result, e := a.renewLab(l.device, signed)
				if !called {
					t.Fatal("confirmation not reached", e)
				}
				if mode == "accept" {
					if e != nil || len(result) == 0 || l.current != succ.digest || l.generation != 2 || !g.permits(succ.digest) || !a.leaseLiveLocked(time.Now(), labels[target], l) {
						t.Fatal("valid confirmation not activated", e)
					}
					retry, re := a.renewLab(l.device, signed)
					if re != nil || !bytes.Equal(result, retry) {
						t.Fatal("idempotent retry failed", re)
					}
				} else {
					if e == nil || len(result) != 0 || l.ctx.Err() == nil || g.permits(succ.digest) {
						t.Fatal("invalid/late outcome admitted")
					}
					latest, pe := g.coldPin()
					if pe != nil {
						t.Fatal(pe)
					}
					if _, pe = readACPWithdrawalV2(a.acpRenewal.withdrawalV2Dir, actual, latest, g.floor, journal, g.capacity, scope.service); pe != nil {
						t.Fatal("missing exact terminal proof", pe)
					}
				}
				if len(a.acpRenewal.pendingV2) != 0 || !a.leaseLiveLocked(time.Now(), labels[1-target], leases[1-target]) {
					t.Fatal("sibling or pending state incorrect")
				}
				for _, lease := range leases {
					if lease.timer != nil {
						lease.timer.Stop()
					}
				}
			})
		}
	}
}
