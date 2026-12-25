//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// Experimental loopback-only reauthorization profile. The frozen wire,
// ordinary gateway admission, and packaged worker remain unchanged.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"time"

	"nbsr.local/interop/nbsr-go-peer/internal/authority"
)

const renewalLabRequestDomain = "NBSR isolated channel reauthorization request v1\x00"
const renewalLabReceiptDomain = "NBSR isolated channel reauthorization receipt v1\x00"
const renewalLabMaxBody = 8192

type renewalLabRequest struct {
	Installation           [16]byte
	Device, Proof, Binding [32]byte
	Service                string
	Session, Channel       [16]byte
	Previous               [32]byte
	Request                [16]byte
	Generation, Seconds    uint64
}
type renewalLabSignedRequest struct {
	Body      renewalLabRequest
	Signature [64]byte
}
type renewalLabReceiptBody struct {
	Request              renewalLabRequest
	Successor            [32]byte
	Generation, Revision uint64
	AcceptedAt, Deadline int64
	ACP                  *acpRenewalReceiptContext `json:",omitempty"`
}
type renewalLabReceipt struct {
	Body      renewalLabReceiptBody
	Grant     []byte
	Signature [64]byte
}

type renewalLabState struct {
	entitlements map[string]int64
	leases       map[string]*renewalLabLease
	usedGrants   map[[32]byte]bool
	lastUnix     int64
	clockInvalid bool
}
type renewalLabLease struct {
	original, current      [32]byte
	device, proof, binding [32]byte
	session, channel       [16]byte
	generation             uint64
	deadline, hard         int64
	ctx                    context.Context
	cancel                 context.CancelFunc
	timer                  *time.Timer
	lastRequest            [32]byte
	usedRequests           map[[16]byte]bool
	lastReceipt            []byte
}

// Domain-separated context for the existing TLS exporter. Only its hash
// crosses the private renewal control, not the raw exporter material.
func renewalLabBindingContext(installation, session, channel [16]byte, original [32]byte) []byte {
	b := append([]byte("NBSR isolated channel renewal exporter v1\x00"), installation[:]...)
	b = append(b, session[:]...)
	b = append(b, channel[:]...)
	return append(b, original[:]...)
}

func renewalLabSigningBytes(domain string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil || len(raw) > renewalLabMaxBody {
		return nil, errLiveLab
	}
	return append([]byte(domain), raw...), nil
}
func signRenewalLabRequest(body renewalLabRequest, key ed25519.PrivateKey) (renewalLabSignedRequest, error) {
	if len(key) != ed25519.PrivateKeySize {
		return renewalLabSignedRequest{}, errLiveLab
	}
	raw, err := renewalLabSigningBytes(renewalLabRequestDomain, body)
	if err != nil {
		return renewalLabSignedRequest{}, err
	}
	return renewalLabSignedRequest{Body: body, Signature: [64]byte(ed25519.Sign(key, raw))}, nil
}
func verifyRenewalLabReceipt(raw []byte, request renewalLabRequest, operator, issuer ed25519.PublicKey, now time.Time) (renewalLabReceipt, error) {
	var result renewalLabReceipt
	if len(raw) == 0 || len(raw) > renewalLabMaxBody || len(operator) != 32 || len(issuer) != 32 || json.Unmarshal(raw, &result) != nil {
		return result, errLiveLab
	}
	canon, err := json.Marshal(result)
	if err != nil || !bytes.Equal(raw, canon) {
		return result, errLiveLab
	}
	msg, err := renewalLabSigningBytes(renewalLabReceiptDomain, result.Body)
	if err != nil || !ed25519.Verify(operator, msg, result.Signature[:]) || result.Body.ACP != nil || result.Body.Request != request || result.Body.Generation != request.Generation+1 || result.Body.Revision == 0 || result.Body.Deadline <= now.Unix() || result.Body.AcceptedAt <= 0 || result.Body.AcceptedAt > now.Unix() || result.Body.AcceptedAt >= result.Body.Deadline || uint64(result.Body.Deadline-result.Body.AcceptedAt) > request.Seconds || result.Body.Successor == request.Previous || sha256.Sum256(result.Grant) != result.Body.Successor {
		return result, errLiveLab
	}
	grant, err := authority.VerifyRouteGrant(result.Grant, issuer, []byte("stage11-fixture"), uint64(now.Unix()))
	if err != nil || grant.Digest != result.Body.Successor || grant.ServiceID != request.Service || grant.ClientSessionKeyThumbprint != sha256.Sum256(request.Proof[:]) || grant.NotBefore != uint64(result.Body.AcceptedAt) || grant.ExpiresAt != uint64(result.Body.Deadline) || grant.PolicyHash != sha256.Sum256([]byte("stage11-ingress-policy")) || grant.AllowedTransport != "tcp" || len(grant.AllowedPorts) != 1 || grant.AllowedPorts[0] != 8443 || len(grant.DestinationEdges) != 1 || grant.DestinationEdges[0] != ingressName {
		return result, errLiveLab
	}
	return result, nil
}

func newSplitMultiRenewalAuthority(now time.Time, installation [16]byte, capacity, pending int, floor string) (*splitMultiAuthority, error) {
	a, err := newSplitMultiAuthority(now, installation, capacity, pending, floor)
	if err != nil {
		return nil, err
	}
	a.renewal = &renewalLabState{entitlements: make(map[string]int64, capacity), leases: make(map[string]*renewalLabLease, capacity), usedGrants: make(map[[32]byte]bool, splitMultiMaxRevisions), lastUnix: now.Unix()}
	a.gate.renewal = a
	return a, nil
}
func (a *splitMultiAuthority) renewalClockLocked(now time.Time) bool {
	if a.renewal == nil {
		return false
	}
	r := a.renewal
	if now.IsZero() || now.Unix() < r.lastUnix {
		r.clockInvalid = true
		for label := range r.leases {
			a.stopRenewalLocked(label)
		}
	}
	if r.clockInvalid {
		return false
	}
	r.lastUnix = now.Unix()
	return true
}
func (a *splitMultiAuthority) stopRenewalLocked(label string) {
	if a.renewal == nil {
		return
	}
	if l := a.renewal.leases[label]; l != nil {
		if l.timer != nil {
			l.timer.Stop()
		}
		l.cancel()
		clear(l.lastReceipt)
		delete(a.renewal.leases, label)
	}
	delete(a.renewal.entitlements, label)
	if a.acpRenewal != nil {
		if grant := a.grants[label]; grant != nil && grant.binding.ACPOwner != nil {
			owner := *grant.binding.ACPOwner
			if c, ok := a.acpRenewal.candidates[owner]; ok {
				clear(c.wire)
				delete(a.acpRenewal.candidates, owner)
			}
		}
	}
}
func (a *splitMultiAuthority) grantRenewalEntitlement(now time.Time, label, service string, admin, short time.Duration) (uint64, int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.renewalClockLocked(now) || admin < time.Second || admin > 8*time.Hour || admin%time.Second != 0 || short > admin {
		return 0, 0, errLiveLab
	}
	rev, expiry, err := a.grantTTLLocked(now, label, service, short)
	if err != nil {
		return 0, 0, err
	}
	a.renewal.entitlements[label] = now.Add(admin).Unix()
	return rev, expiry, nil
}
func (a *splitMultiAuthority) leaseLiveLocked(now time.Time, label string, l *renewalLabLease) bool {
	if !a.renewalClockLocked(now) || a.renewal.leases[label] != l || l.ctx.Err() != nil || now.Unix() >= l.deadline || now.Unix() >= l.hard {
		return false
	}
	g := a.grants[label]
	if a.acpRenewal != nil {
		if p := a.acpRenewal.pendingV2[label]; p != nil {
			return g == p.next && p.lease == l && a.gate.pendingACPLeaseV2(p)
		}
	}
	return g != nil && g.binding.Digest == l.current && a.gate.permits(l.current)
}
func (a *splitMultiAuthority) timerLocked(label string, l *renewalLabLease) {
	if l.timer != nil {
		l.timer.Stop()
	}
	generation := l.generation
	l.timer = time.AfterFunc(time.Until(time.Unix(l.deadline, 0)), func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.renewal.leases[label] != l || l.generation != generation {
			return
		}
		now := time.Now()
		if now.Unix() < l.deadline && l.ctx.Err() == nil {
			a.timerLocked(label, l)
			return
		}
		l.cancel()
	})
}
func (a *splitMultiAuthority) authorizeRenewable(parent context.Context, der []byte, state tls.ConnectionState) (liveBinding, context.Context, func(), func([32]byte) bool, func(Envelope) bool, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if !a.renewalClockLocked(now) || !a.expireLocked(now) {
		return liveBinding{}, nil, nil, nil, nil, false
	}
	fingerprint := sha256.Sum256(der)
	for label, g := range a.grants {
		if sha256.Sum256(g.binding.Leaf) != fingerprint || !bytes.Equal(g.binding.Leaf, der) {
			continue
		}
		limit, ok := a.renewal.entitlements[label]
		cert, err := x509.ParseCertificate(der)
		if !ok || err != nil || a.renewal.leases[label] != nil || a.renewal.usedGrants[g.binding.Digest] || len(a.renewal.usedGrants) >= splitMultiMaxRevisions || !a.gate.permits(g.binding.Digest) {
			break
		}
		hard := min(limit, cert.NotAfter.Unix(), now.Add(60*time.Minute).Unix())
		if hard < g.binding.Expires || now.Unix() >= g.binding.Expires {
			break
		}
		ctx, cancel := context.WithDeadline(parent, time.Unix(hard, 0))
		l := &renewalLabLease{original: g.binding.Digest, current: g.binding.Digest, device: fingerprint, proof: g.binding.Proof, generation: 1, deadline: g.binding.Expires, hard: hard, ctx: ctx, cancel: cancel, usedRequests: make(map[[16]byte]bool)}
		a.renewal.leases[label] = l
		a.timerLocked(label, l)
		release := func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if a.renewal.leases[label] == l {
				if l.timer != nil {
					l.timer.Stop()
				}
				l.cancel()
				clear(l.lastReceipt)
				delete(a.renewal.leases, label)
			}
		}
		permit := func(d [32]byte) bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			return d == l.original && a.leaseLiveLocked(time.Now(), label, l)
		}
		observed := func(reply Envelope) bool {
			a.mu.Lock()
			defer a.mu.Unlock()
			if !a.leaseLiveLocked(time.Now(), label, l) || l.session != ([16]byte{}) || reply.SessionID == ([16]byte{}) || len(bytesValue(reply.Body[1])) != 16 || len(bytesValue(reply.Body[3])) != 32 || [32]byte(bytesValue(reply.Body[3])) != l.original {
				return false
			}
			channel := [16]byte(bytesValue(reply.Body[1]))
			if channel == ([16]byte{}) || a.renewal.usedGrants[l.original] || len(a.renewal.usedGrants) >= splitMultiMaxRevisions {
				return false
			}
			exporter, err := state.ExportKeyingMaterial("EXPORTER-NBSR-Service-Channel-v2", renewalLabBindingContext(a.registry.installation, reply.SessionID, channel, l.original), 32)
			if err != nil || len(exporter) != 32 {
				return false
			}
			l.binding = sha256.Sum256(exporter)
			clear(exporter)
			l.session, l.channel = reply.SessionID, channel
			a.renewal.usedGrants[l.original] = true
			return true
		}
		return g.binding, ctx, release, permit, observed, true
	}
	return liveBinding{}, nil, nil, nil, nil, false
}

func (a *splitMultiAuthority) renewLab(peer [32]byte, signed renewalLabSignedRequest) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if !a.renewalClockLocked(now) || !a.expireLocked(now) {
		return nil, errLiveLab
	}
	req := signed.Body
	if req.Device != peer || req.Installation != a.registry.installation || req.Service != a.gate.routeScope().service || req.Request == ([16]byte{}) || req.Seconds == 0 || req.Seconds > uint64(splitMultiMaxGrantTTL/time.Second) {
		return nil, errLiveLab
	}
	msg, err := renewalLabSigningBytes(renewalLabRequestDomain, req)
	if err != nil {
		return nil, err
	}
	for label, l := range a.renewal.leases {
		if l.device != peer {
			continue
		}
		if (a.acpRenewal != nil && a.acpRenewal.pendingV2[label] != nil) || !a.leaseLiveLocked(now, label, l) || l.session == ([16]byte{}) || req.Session != l.session || req.Channel != l.channel || req.Proof != l.proof || req.Binding != l.binding || l.binding == ([32]byte{}) || !ed25519.Verify(l.proof[:], msg, signed.Signature[:]) {
			return nil, errLiveLab
		}
		requestDigest := sha256.Sum256(msg)
		if requestDigest == l.lastRequest && len(l.lastReceipt) > 0 {
			return append([]byte(nil), l.lastReceipt...), nil
		}
		if l.usedRequests[req.Request] || len(l.usedRequests) >= splitMultiMaxRevisions || len(a.renewal.usedGrants) >= splitMultiMaxRevisions || req.Previous != l.current || req.Generation != l.generation || l.generation >= splitMultiMaxRevisions || a.revision >= splitMultiMaxRevisions {
			return nil, errLiveLab
		}
		expiry := min(now.Unix()+int64(req.Seconds), l.hard)
		if expiry <= l.deadline {
			return nil, errLiveLab
		}
		old := a.grants[label]
		var wire []byte
		var digest [32]byte
		var acpIssuedAt uint64
		var owner [32]byte
		if a.acpRenewal != nil {
			if old.binding.ACPOwner == nil {
				return nil, errLiveLab
			}
			owner = *old.binding.ACPOwner
			candidate, ok := a.acpRenewal.candidates[owner]
			if !ok || candidate.request != req {
				return nil, errLiveLab
			}
			delete(a.acpRenewal.candidates, owner)
			wire = candidate.wire
			grant, e := verifyACPCandidate(wire, a.acpRenewal.issuer, a.gate.routeScope(), a.acpRenewal.policy, l.proof, now)
			if e != nil || int64(grant.ExpiresAt) > expiry || int64(grant.ExpiresAt) <= l.deadline {
				clear(wire)
				return nil, errLiveLab
			}
			digest, expiry, acpIssuedAt = grant.Digest, int64(grant.ExpiresAt), grant.NotBefore
		} else {
			pin, artifact, e := issueIngressWithFixtureSigner(uint64(now.Unix()), l.proof[:], uint64(expiry-now.Unix()), a.issuer)
			if e != nil {
				return nil, e
			}
			wire, digest = artifact, pin.digest
		}
		defer clear(wire)
		next := &splitMultiAuthorization{binding: liveBinding{Leaf: old.binding.Leaf, Proof: l.proof, Digest: digest, Expires: expiry, ACPOwner: old.binding.ACPOwner}, epoch: uint64(now.Unix()), revision: a.revision + 1, at: now.UTC()}
		if digest == l.current || a.renewal.usedGrants[digest] {
			return nil, errLiveLab
		}
		body := renewalLabReceiptBody{Request: req, Successor: digest, Generation: l.generation + 1, Revision: next.revision, AcceptedAt: now.Unix(), Deadline: expiry}
		var raw []byte
		if a.acpRenewal == nil {
			receiptMsg, e := renewalLabSigningBytes(renewalLabReceiptDomain, body)
			if e != nil {
				return nil, e
			}
			raw, e = json.Marshal(renewalLabReceipt{Body: body, Grant: wire, Signature: [64]byte(ed25519.Sign(a.operator, receiptMsg))})
			if e != nil || len(raw) > renewalLabMaxBody {
				return nil, errLiveLab
			}
		}
		if !a.leaseLiveLocked(time.Now(), label, l) {
			return nil, errLiveLab
		}
		if a.acpRenewal != nil {
			body.ACP = &acpRenewalReceiptContext{Owner: owner, IssuedAt: acpIssuedAt}
			if err = a.gate.prepareACPSuccessorReceipt(body, l); err != nil {
				return nil, err
			}
			defer a.gate.abandonACPSuccessorReceipt(body)
		}
		if err = a.applyLocked(now, label, next); err != nil {
			return nil, err
		}
		completion := time.Now()
		appliedOK := true
		if a.acpRenewal != nil {
			body.AcceptedAt = completion.Unix()
			body.ACP = &acpRenewalReceiptContext{Owner: owner, IssuedAt: acpIssuedAt}
			// Gate signs only its verified current pin and applied floor. The
			// source confirmation is a local durable callback, not network I/O.
			raw, err = a.gate.signAppliedACPSuccessor(body, wire)
			if err != nil {
				appliedOK = false
			} else {
				receipt, e := verifyACPRenewalReceipt(raw, req, owner, a.acpRenewal.pin, a.acpRenewal.issuer, a.gate.routeScope(), a.acpRenewal.policy, completion)
				if e != nil {
					appliedOK = false
				} else {
					confirmCtx, cancel := context.WithDeadline(context.Background(), time.Unix(l.deadline, 0))
					proof, e := VerifyRoadmapACPCommitReceipt(raw, [32]byte(a.acpRenewal.pin), owner, req.Previous, receipt.Body.Successor, req.Generation, sha256.Sum256(req.Proof[:]), uint64(completion.Unix()))
					if e != nil {
						appliedOK = false
					} else {
						if a.acpRenewal.pendingV2 != nil {
							cancel()
							return a.confirmACPRenewalV2Locked(label, l, old, next, proof, requestDigest, raw)
						}
						ack, e := a.acpRenewal.confirmed(confirmCtx, owner, req.Previous, receipt.Body.Successor, req.Generation, raw)
						if e != nil || ack.SourceRevision <= a.acpRenewal.lastSourceRevision || persistACPCommitOutcome(a.acpRenewal.commitDir, a.gate.floor, ack, proof, [32]byte(a.acpRenewal.pin), a.acpRenewal.sourcePin) != nil {
							appliedOK = false
						} else {
							a.acpRenewal.lastSourceRevision = ack.SourceRevision
						}
					}
					cancel()
				}
			}
		}
		completion = time.Now()
		if !appliedOK || !a.renewalClockLocked(completion) || l.ctx.Err() != nil || completion.Unix() >= l.deadline {
			// Do not publish a successor if the predecessor expired during apply.
			// Even if floor cleanup fails, the renewable application admission reads a.grants.
			withdrawn := a.applyLocked(completion, label, nil) == nil
			a.stopRenewalLocked(label)
			delete(a.grants, label)
			delete(a.capabilities, label)
			if withdrawn && a.acpRenewal != nil && a.acpRenewal.pendingV2 == nil {
				d, have := acpSuccessorDecisionFor(body)
				if have && !a.acpRenewal.savedWithdrawals[owner] && len(a.acpRenewal.savedWithdrawals) < a.registry.capacity {
					if receipt, e := a.gate.signAppliedACPLineageWithdrawal(d); e == nil {
						if persistACPLineageWithdrawal(a.acpRenewal.withdrawalDir, receipt, a.registry.capacity) == nil {
							a.acpRenewal.savedWithdrawals[owner] = true
						}
					}
				}
			}
			a.registry.mu.Lock()
			a.registry.rows[label].state = "revoked"
			a.registry.mu.Unlock()
			return nil, errLiveLab
		}
		clear(old.wire)
		a.grants[label] = next
		l.current, l.deadline, l.generation = digest, expiry, body.Generation
		a.renewal.usedGrants[digest] = true
		l.usedRequests[req.Request] = true
		clear(l.lastReceipt)
		l.lastRequest, l.lastReceipt = requestDigest, append([]byte(nil), raw...)
		a.timerLocked(label, l)
		return raw, nil
	}
	return nil, errLiveLab
}
func (a *splitMultiAuthority) renewalHTTP() http.Handler {
	// One bounded admission window per installation, no unbounded pending
	// renewals. Overload is not authorization denial.
	slots := make(chan struct{}, a.registry.capacity)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remote, remoteErr := netip.ParseAddrPort(r.RemoteAddr)
		if remoteErr != nil || !remote.Addr().IsLoopback() || r.ProtoMajor != 2 || a.renewal == nil || r.Method != http.MethodPost || r.URL.Path != "/reauthorize" || r.URL.RawQuery != "" || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) != 1 {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		if r.Context().Err() != nil {
			http.Error(w, "cancelled", http.StatusRequestTimeout)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, renewalLabMaxBody+1))
		var req renewalLabSignedRequest
		if err != nil || len(raw) > renewalLabMaxBody || json.Unmarshal(raw, &req) != nil {
			http.Error(w, "invalid", 400)
			return
		}
		canonical, err := json.Marshal(req)
		if err != nil || !bytes.Equal(raw, canonical) {
			http.Error(w, "invalid", 400)
			return
		}
		result, err := a.renewLab(sha256.Sum256(r.TLS.PeerCertificates[0].Raw), req)
		if err != nil {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(result)
	})
}
