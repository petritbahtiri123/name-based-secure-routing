//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	quic "github.com/quic-go/quic-go"
	"io"
	"nbsr.local/interop/nbsr-go-peer/internal/authority"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Actual QUIC application admission and selective terminal withdrawal through
// the independent V3 static gate at a revision above 256. The prior control
// transitions are signed synthetic decisions for two other, terminal owners;
// this test does not claim live renewal across those transitions.
func TestAuthorityV3ActualStaticBeyondLegacyBoundary(t *testing.T) {
	exerciseAuthorityV3ActualBoundary(t, false, false, false, 0)
}
func TestAuthorityV3ActualBoundSessions(t *testing.T) {
	exerciseAuthorityV3ActualBoundary(t, true, false, false, 0)
}
func TestAuthorityV3ActualBoundTerminalPersistenceFailure(t *testing.T) {
	exerciseAuthorityV3ActualBoundary(t, true, true, false, 0)
}
func TestAuthorityV3ActualRenewableFixture(t *testing.T) {
	exerciseAuthorityV3ActualBoundary(t, true, false, true, 0)
}
func TestAuthorityV3ActualRenewableMissingACK(t *testing.T) {
	exerciseAuthorityV3ActualBoundary(t, true, false, true, 1)
}
func TestAuthorityV3ActualRenewableLateACK(t *testing.T) {
	exerciseAuthorityV3ActualBoundary(t, true, false, true, 2)
}
func exerciseAuthorityV3ActualBoundary(t *testing.T, renewable, blockedTerminal, renew bool, failACK int) {
	for target := 0; target < 2; target++ {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			gen := func() (ed25519.PublicKey, ed25519.PrivateKey) {
				pub, key, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				return pub, key
			}
			ip, issuer := gen()
			gp, gkey := gen()
			sp, source := gen()
			op, operator := gen()
			p := compactV3TestProfile()
			p.Gateway = [32]byte(gp)
			p.Issuer = [32]byte(ip)
			p.Source = [32]byte(sp)
			p.Operator = [32]byte(op)
			p.Installation = randomFixtureID()
			scope := (ingressPolicy{}).routeScope()
			p.Service = scope.service
			p.GatewayScope = coldScopeDigest(scope)
			p.Policy = sha256.Sum256([]byte("stage11-ingress-policy"))
			gate := &liveLabGate{installation: p.Installation, operator: op, capacity: 4, commissioned: &scope}
			store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
			if renewable {
				gate.authorityV3Renewal = &authorityV3RenewableGate{Store: store, Profile: p, Key: gkey}
			}
			server, e := fixtureLeafUntil(scope.destinationEdge, x509.ExtKeyUsageServerAuth, 3*time.Minute)
			if e != nil {
				t.Fatal(e)
			}
			var hits atomic.Int32
			release := make(chan struct{})
			middle := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				length := "2"
				if renew {
					length = "3"
				}
				w.Header().Set("Content-Length", length)
				_, _ = io.WriteString(w, "P")
				w.(http.Flusher).Flush()
				if renew {
					select {
					case <-middle:
						_, _ = io.WriteString(w, "M")
						w.(http.Flusher).Flush()
					case <-r.Context().Done():
						return
					case <-ctx.Done():
						return
					}
				}
				select {
				case <-release:
					_, _ = io.WriteString(w, "Q")
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			}))
			defer origin.Close()
			gateway, e := bindLiveGatewayAt(ctx, gate, netip.MustParseAddrPort("127.0.0.1:0"), server, p.Issuer, netip.MustParseAddrPort(origin.Listener.Addr().String()), nil)
			if e != nil {
				t.Fatal(e)
			}
			defer gateway.close()
			h := func(x string) [32]byte { return sha256.Sum256([]byte(x)) }
			floor := func(rev uint64) RoadmapACPRetentionFloorV2 {
				f := RoadmapACPRetentionFloorV2{SourceOperator: p.SourceOperator, Profile: p.SourceProfile, Generation: rev, Checkpoint: h(fmt.Sprintf("static-source-%d", rev))}
				m := append([]byte("NBSR-DESKTOP-LAB-POLICY-ANCHOR-v1\x00"), p.Scope[:]...)
				m = append(m, f.Checkpoint[:]...)
				m = binary.BigEndian.AppendUint64(m, rev)
				f.SignedEvidence = ed25519.Sign(source, m)
				return f
			}
			now := time.Now().Unix()
			f0 := floor(1)
			var pops [2]ed25519.PrivateKey
			var initials []authorityV3Initial
			for i := 0; i < 2; i++ {
				pub, pop := gen()
				pops[i] = pop
				row := authorityV3Row{Owner: p.Owners[i], Device: h(fmt.Sprintf("synthetic-device-%d", i)), Proof: [32]byte(pub), Current: h(fmt.Sprintf("synthetic-grant-%d", i)), Binding: h(fmt.Sprintf("synthetic-binding-%d", i)), Session: [16]byte{byte(i + 1)}, Channel: [16]byte{byte(i + 3)}, Generation: 1, Deadline: now + 1, HardDeadline: now + 180}
				claim, e := signAuthorityV3Initial(p, row, f0, source)
				if e != nil {
					t.Fatal(e)
				}
				initials = append(initials, claim)
			}
			clients := make([]*liveClientFixture, 2)
			artifacts := make([]authorityV3LiveArtifact, 2)
			for i := 0; i < 2; i++ {
				// The existing static grant lasts 180 seconds. Allow fixture certificate
				// issuance to cross a wall-clock second without putting it past NotAfter.
				clientLifetime := 3 * time.Minute
				if !renew {
					clientLifetime = 4 * time.Minute
				}
				c, e := makeLiveClientForScope(ownedWirepeerTestDir(t), fmt.Sprintf("v3-%d", i), server, clientLifetime, scope)
				if e != nil {
					t.Fatal(e)
				}
				clients[i] = c
				b, e := c.makeGrant(gateway.listener.Addr().String(), issuer)
				if renew {
					pub := c.public()
					ipol, wire, err := issueIngressWithFixtureSigner(uint64(time.Now().Unix()), pub[:], 12, issuer)
					if err != nil {
						t.Fatal(err)
					}
					c.client.Transport.policy = ipol
					c.client.Transport.wire = wire
					b.Digest = ipol.digest
				}
				if e != nil {
					t.Fatal(e)
				}
				owner := p.Owners[i+2]
				b.ACPOwner = &owner
				wire := append([]byte(nil), c.client.Transport.wire...)
				verified, e := authority.VerifyRouteGrant(wire, ip, []byte(scope.issuerKID), uint64(time.Now().Unix()))
				if e != nil {
					t.Fatal(e)
				}
				b.Expires = int64(verified.ExpiresAt)
				if verified.PolicyHash != p.Policy || verified.Digest != b.Digest {
					t.Fatal("fixture issuer binding")
				}
				hard := b.Expires
				if renew {
					hard = c.tls.Leaf.NotAfter.Unix()
				}
				row := authorityV3Row{Owner: owner, Device: sha256.Sum256(b.Leaf), Proof: b.Proof, Current: b.Digest, Generation: 1, Deadline: b.Expires, HardDeadline: hard}
				claim, e := signAuthorityV3Initial(p, row, f0, source)
				if e != nil {
					t.Fatal(e)
				}
				initials = append(initials, claim)
				artifacts[i] = authorityV3LiveArtifact{Binding: b, Grant: wire}
				if !sharedACPDenied(ctx, c) {
					t.Fatal("unprovisioned gate admitted")
				}
			}
			pin, e := store.provision(p, initials, f0, gkey)
			if e != nil {
				t.Fatal(e)
			}
			for n := 0; n < 130; n++ {
				st, e := store.read(p, pin)
				if e != nil {
					t.Fatal(e)
				}
				i := n % 2
				r := st.Rows[i]
				d := acpSuccessorDecision{Request: renewalLabRequest{Installation: p.Installation, Device: r.Device, Proof: r.Proof, Binding: r.Binding, Service: p.Service, Session: r.Session, Channel: r.Channel, Previous: r.Current, Request: [16]byte{byte(n + 1)}, Generation: r.Generation, Seconds: uint64(r.Deadline - now + 1)}, Owner: r.Owner, Successor: h(fmt.Sprintf("static-synthetic-%d", n)), Generation: r.Generation + 1, Revision: st.Revision + 1, IssuedAt: uint64(now), Deadline: r.Deadline + 1}
				req, e := signRenewalLabRequest(d.Request, pops[i])
				if e != nil {
					t.Fatal(e)
				}
				proof, applied, e := store.prepare(p, pin, d, req, now, gkey)
				if e != nil {
					t.Fatal(e)
				}
				f := floor(uint64(n + 2))
				ack, e := signAuthorityV3Outcome(store, p, applied, proof, d, f, source)
				if e != nil {
					t.Fatal(e)
				}
				pin, e = store.confirm(p, applied, ack, f, now, gkey)
				if e != nil {
					t.Fatal(e)
				}
			}
			for i := 0; i < 2; i++ {
				st, e := store.read(p, pin)
				if e != nil {
					t.Fatal(e)
				}
				terminal, e := signAuthorityV3Terminal(p, pin, st.Rows[i], st.Revision+1, operator)
				if e != nil {
					t.Fatal(e)
				}
				pin, e = store.revoke(p, pin, terminal, gkey)
				if e != nil {
					t.Fatal(e)
				}
			}
			st, e := store.read(p, pin)
			if e != nil || st.Revision != 263 {
				t.Fatal("revision", e, st.Revision)
			}
			// No V2 floor directory or policy snapshot exists on this gate.
			if e = gate.installAuthorityV3Static(store, p, pin, artifacts); e != nil {
				t.Fatal("install V3", e)
			}
			streams := make([]*splitMultiActiveStream, 2)
			for i, c := range clients {
				stream, e := splitMultiOpen(ctx, c.client, fmt.Sprintf("%032x", i+1))
				if e != nil {
					t.Fatal("real V3 admission", e)
				}
				streams[i] = stream
				defer stream.close()
				var first [1]byte
				if _, e = io.ReadFull(stream.body, first[:]); e != nil || first[0] != 'P' {
					t.Fatal("initial origin bytes", e)
				}
			}
			if renewable {
				gate.mu.Lock()
				live := gate.authorityV3Live
				gate.mu.Unlock()
				if live.State.Revision != 265 || live.Pin == pin {
					t.Fatal("verified session binding did not durably advance")
				}
				st, e = store.read(p, live.Pin)
				if e != nil {
					t.Fatal(e)
				}
				pin = live.Pin
				for i, stream := range streams {
					row := st.Rows[i+2]
					sid, cid := stream.peer.config.SessionID, stream.channel.ChannelID()
					raw, e := stream.peer.client.ExportKeyingMaterial(renewalLabBindingContext(p.Installation, sid, cid, row.Current))
					if e != nil || row.Binding != sha256.Sum256(raw) || row.Session != sid || row.Channel != cid || row.Generation != 1 {
						t.Fatal("persisted session/exporter does not match actual peer", e)
					}
					clear(raw)
					if !sharedACPDenied(ctx, clients[i]) {
						t.Fatal("bound original grant allowed fresh connection")
					}
					if _, e = store.bindSession(p, pin, row.Owner, row.Device, row.Proof, row.Current, row.Binding, row.Session, row.Channel, now, gkey); e == nil {
						t.Fatal("store allowed duplicate session binding")
					}
				}
			}
			creditSlot := uint64(1)
			alreadyRevoked := false
			if renew {
				predecessor := int64(0)
				order := []int{0, 1}
				if failACK != 0 {
					order = []int{1 - target, target}
				}
				for _, i := range order {
					c := clients[i]
					row := st.Rows[i+2]
					predecessor = max(predecessor, row.Deadline)
					pub := c.public()
					ipol, wire, e := issueIngressWithFixtureSigner(uint64(time.Now().Unix()), pub[:], 40, issuer)
					if e != nil {
						t.Fatal(e)
					}
					request := renewalLabRequest{Installation: p.Installation, Device: row.Device, Proof: row.Proof, Binding: row.Binding, Service: p.Service, Session: row.Session, Channel: row.Channel, Previous: row.Current, Request: randomFixtureID(), Generation: row.Generation, Seconds: 40}
					signed, e := signRenewalLabRequest(request, c.proof)
					if e != nil {
						t.Fatal(e)
					}
					outcome, e := gate.renewAuthorityV3(ctx, row.Device, signed, wire, func(ctx context.Context, dir string, profile RoadmapAuthorityV3Profile, expectedPin [32]byte, applied RoadmapAuthorityV3Applied, expected RoadmapAuthorityV3Decision) (RoadmapAuthorityV3Outcome, RoadmapACPRetentionFloorV2, error) {
						if e := VerifyRoadmapAuthorityV3Applied(dir, profile, expectedPin, applied, expected); e != nil {
							return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, e
						}
						if expected.Owner != row.Owner || expected.Request != request || expected.Successor != ipol.digest {
							t.Error("unexpected decision")
							return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
						}
						bad := expectedPin
						bad[0] ^= 1
						if VerifyRoadmapAuthorityV3Applied(dir, profile, bad, applied, expected) == nil {
							t.Error("wrong independently expected pin")
							return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
						}
						probe, cancel := context.WithTimeout(ctx, time.Second)
						defer cancel()
						raw, decision, e := compactV3ProbeCredit(probe, streams[i].channel, 1)
						if raw != nil {
							_ = raw.Close()
						}
						if e != nil || decision != 1 || hits.Load() != 2 {
							t.Error("pending fresh stream not denied", e, decision, hits.Load())
							return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
						}
						f := floor(applied.Body.PriorSourceFloor + 1)
						if failACK == 1 && i == target {
							return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
						}
						o, e := SignRoadmapAuthorityV3Outcome(dir, profile, expectedPin, applied, expected, f, source)
						if e == nil && failACK == 2 && i == target {
							pending, e := store.read(profile, expectedPin)
							if e != nil {
								return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, e
							}
							term, e := signAuthorityV3Terminal(profile, expectedPin, pending.Rows[i+2], pending.Revision+1, operator)
							if e == nil {
								e = gate.revokeAuthorityV3(term)
							}
							if e != nil {
								return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, e
							}
						}
						return o, f, e
					})
					if failACK != 0 && i == target {
						if e == nil {
							t.Fatal("failure or late ACK activated target")
						}
						if !errors.Is(e, errLiveLab) {
							t.Fatal("missing fail-closed error class")
						}
						if failACK == 1 && !strings.Contains(e.Error(), "source confirmation refused") {
							t.Fatal("missing diagnostic for refused source confirmation")
						}
						gate.mu.Lock()
						live := gate.authorityV3Live
						gate.mu.Unlock()
						pin, st = live.Pin, live.State
						if failACK == 1 {
							if st.Rows[i+2].Pending.Successor != ipol.digest || st.Rows[i+2].Current != row.Current {
								t.Fatal("failed confirmation unexpectedly published successor")
							}
							term, e := signAuthorityV3Terminal(p, pin, st.Rows[i+2], st.Revision+1, operator)
							if e != nil || gate.revokeAuthorityV3(term) != nil {
								t.Fatal("failed candidate terminal disposition", e)
							}
							gate.mu.Lock()
							live = gate.authorityV3Live
							gate.mu.Unlock()
							pin, st = live.Pin, live.State
						}
						if !st.Rows[i+2].Terminal || st.Rows[i+2].Pending != (acpSuccessorDecision{}) {
							t.Fatal("pending candidate not retained as terminal")
						}
						var data [1]byte
						n, e := streams[i].body.Read(data[:])
						var reset *quic.StreamError
						if n != 0 || !errors.As(e, &reset) || !reset.Remote {
							t.Fatal("target not remotely reset", e)
						}
						probe, cancel := context.WithTimeout(ctx, time.Second)
						raw, credit, e := compactV3ProbeCredit(probe, streams[i].channel, 2)
						if raw != nil {
							_ = raw.Close()
						}
						cancel()
						if e != nil || credit != 1 || !sharedACPDenied(ctx, clients[i]) || hits.Load() != 2 {
							t.Fatal("target failure fresh use", e, credit, hits.Load())
						}
						alreadyRevoked = true
						continue
					}
					if e != nil || outcome.Body.Applied.Body.Decision.Successor != ipol.digest {
						t.Fatal("actual renewal fixture", e)
					}
					gate.mu.Lock()
					live := gate.authorityV3Live
					gate.mu.Unlock()
					pin, st = live.Pin, live.State
					if st.Rows[i+2].Generation != 2 || st.Rows[i+2].Current != ipol.digest {
						t.Fatal("source acknowledged but current state absent")
					}
				}
				timer := time.NewTimer(time.Until(time.Unix(predecessor+1, 0)))
				select {
				case <-ctx.Done():
					timer.Stop()
					t.Fatal(ctx.Err())
				case <-timer.C:
				}
				close(middle)
				for i, stream := range streams {
					if alreadyRevoked && i == target {
						continue
					}
					var marker [1]byte
					if _, e := io.ReadFull(stream.body, marker[:]); e != nil || marker[0] != 'M' {
						t.Fatal("original stream did not survive previous deadline", e)
					}
				}
				if st.Revision != 269 {
					t.Fatal("expected two genuine renewals revision269", st.Revision)
				}
				creditSlot = 2
			}
			if !alreadyRevoked {
				old := pin
				terminal, e := signAuthorityV3Terminal(p, pin, st.Rows[target+2], st.Revision+1, operator)
				if e != nil {
					t.Fatal(e)
				}
				if renewable {
					forged := terminal
					forged.Signature[0] ^= 1
					if e = gate.revokeAuthorityV3(forged); e == nil {
						t.Fatal("accepted forged terminal intent")
					}
					gate.mu.Lock()
					stillAlive := gate.authorityV3Renewal.leases[target+2].ctx.Err() == nil
					gate.mu.Unlock()
					if !stillAlive {
						t.Fatal("invalid terminal fenced target")
					}
					if blockedTerminal {
						if e = store.lock(func() error {
							if gate.revokeAuthorityV3(terminal) == nil {
								t.Fatal("terminal mutation unexpectedly persisted with writer lock")
							}
							gate.mu.Lock()
							defer gate.mu.Unlock()
							x, y := gate.authorityV3Renewal.leases[target+2], gate.authorityV3Renewal.leases[3-target]
							if x == nil || x.ctx.Err() == nil || y == nil || y.ctx.Err() != nil || gate.revision != 265 {
								t.Fatal("valid terminal must fence only target even when persistence fails")
							}
							return nil
						}); e != nil {
							t.Fatal(e)
						}
					}
					if e = gate.revokeAuthorityV3(terminal); e != nil {
						t.Fatal("bound terminal", e)
					}
					if e = gate.revokeAuthorityV3(terminal); e == nil {
						t.Fatal("terminal replay")
					}
				} else {
					pin, e = store.revoke(p, pin, terminal, gkey)
					if e != nil {
						t.Fatal(e)
					}
					if e = gate.installAuthorityV3Static(store, p, old, artifacts); e == nil {
						t.Fatal("old external pin")
					}
					if e = gate.installAuthorityV3Static(store, p, pin, []authorityV3LiveArtifact{artifacts[1-target]}); e != nil {
						t.Fatal("terminal install", e)
					}
				}
				var one [1]byte
				n, e := streams[target].body.Read(one[:])
				var reset *quic.StreamError
				if n != 0 || !errors.As(e, &reset) || !reset.Remote {
					t.Fatal("target not explicitly revoked", e)
				}
				if renewable {
					probeCtx, cancel := context.WithTimeout(ctx, time.Second)
					raw, decision, e := compactV3ProbeCredit(probeCtx, streams[target].channel, creditSlot)
					if raw != nil {
						_ = raw.Close()
					}
					cancel()
					if e != nil || decision != 1 {
						t.Fatal("target same-connection explicit credit denial", e, decision)
					}
				}
				if !sharedACPDenied(ctx, clients[target]) {
					t.Fatal("target fresh TLS denial")
				}
			}
			close(release)
			rest, e := io.ReadAll(streams[1-target].body)
			if e != nil || string(rest) != "Q" || hits.Load() != 2 {
				t.Fatal("sibling continuity", e, string(rest), hits.Load())
			}
			if renewable {
				probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				stream := streams[1-target]
				raw, decision, e := compactV3ProbeCredit(probeCtx, stream.channel, creditSlot)
				if e != nil || decision != 0 || raw.StreamID() == stream.stream.StreamID() {
					t.Fatal("sibling same-connection credit", e, decision)
				}
				if _, e = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %032x\r\n\r\n", scope.service, 100); e != nil {
					t.Fatal(e)
				}
				if e = raw.Close(); e != nil {
					t.Fatal(e)
				}
				response, e := http.ReadResponse(bufio.NewReader(raw), nil)
				if e != nil {
					t.Fatal(e)
				}
				got, e := io.ReadAll(response.Body)
				_ = response.Body.Close()
				want := "PQ"
				if renew {
					want = "PMQ"
				}
				if e != nil || response.StatusCode != http.StatusOK || string(got) != want || hits.Load() != 3 {
					t.Fatal("sibling new application response", e, string(got), hits.Load())
				}
			}
			wantRevision := uint64(264)
			if renewable {
				wantRevision = 266
			}
			if renew {
				wantRevision = 270
			}
			if alreadyRevoked {
				wantRevision = 269
			}
			if gate.revision != wantRevision || gate.cold != nil || gate.floor != "" {
				t.Fatal("unexpected legacy authority")
			}
			if alreadyRevoked {
				t.Log("target failure or signed late ACK never activated, sibling same connection survives predecessor deadline; issuer/source fixture only")
			} else if renew {
				t.Log("real QUIC prior-deadline continuity, two issuer-signed successors, source fixture ACK, rev269 and terminal270; not real ACP source ledger")
			} else if renewable {
				t.Log("real QUIC bootstrap rev263, actual exporter-bound session revisions264/265, selective terminal266; synthetic prior control history")
			} else {
				t.Log("real QUIC admission at independent V3 revision263, actual selective terminal revision264; synthetic prior control history")
			}
		})
	}
}
