//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Only this trusted test caller owns OS-protected operator keys. The real pair
// and source binaries receive the public pins and exact signed frames only.
type commissionedExternalLivePair struct {
	*commissionedExternalPair
	signers        []identity.Signer
	heldClients    []*heldClientTestProcess
	heldTest       *testing.T
	pins           [2][32]byte
	keys           [2]ed25519.PrivateKey
	scope          [32]byte
	seq            uint64
	checkedAuditor bool
	independent    bool
	auditClockTick bool
	held           bool
	holderPin      [32]byte
}

func newExternalLivePair(t *testing.T, p *commissionedExternalPair, signers []identity.Signer) *commissionedExternalLivePair {
	t.Helper()
	x := &commissionedExternalLivePair{commissionedExternalPair: p, signers: signers}
	root := idempotencyTestRoot(t)
	for i, name := range []string{"precommission-admin.key", "precommission-auditor.key"} {
		path := filepath.Join(root, name)
		pin, e := NewDesktopLabProtectedKey(path)
		if e != nil {
			t.Fatal(e)
		}
		key, e := OpenDesktopLabProtectedKey(path, pin)
		if e != nil {
			t.Fatal(e)
		}
		x.pins[i], x.keys[i] = pin, key
	}
	return x
}
func (p *commissionedExternalLivePair) StartSource(c commissionedSourceBootstrap) (commissionedSourceReady, error) {
	var ready commissionedLiveSourceReady
	var source commissionedSourceReady
	op := "source_live"
	if p.independent {
		op = "source_live_independent"
		if p.held {
			op = "source_live_independent_held"
		}
	}
	if e := p.call(op, commissionedLiveSourceBootstrap{Source: c, Admin: p.pins[0], Auditor: p.pins[1]}, &ready, 25*time.Second); e != nil {
		return source, e
	}
	if ready.Scope == ([32]byte{}) || ready.Op != "enrollment_ready" || ready.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || ready.EnrollmentKey != c.SourcePins[5] || ready.ACPKey != c.SourcePins[4] || !commissionedReadyCertificate(ready.TLS, c.SourcePins[6], "localhost") || len(ready.ClientCAs) != len(c.Devices) || (len(p.heldClients) == 0 && len(p.signers) != len(c.Devices) || len(p.heldClients) > 0 && (len(p.heldClients) != len(c.Devices) || p.heldTest == nil || len(p.signers) != 0)) {
		return source, ErrBindingMismatch
	}
	roots := x509.NewCertPool()
	cert, e := x509.ParseCertificate(ready.TLS)
	if e != nil {
		return source, e
	}
	roots.AddCert(cert)
	ca := x509.NewCertPool()
	for _, der := range ready.ClientCAs {
		v, e := x509.ParseCertificate(der)
		if e != nil {
			return source, e
		}
		ca.AddCert(v)
	}
	now := func() uint64 { return uint64(time.Now().Unix()) }
	at := now()
	ap, e := ACPResultSigningPurpose()
	if e != nil {
		return source, e
	}
	ep, e := EnrollmentResultSigningPurpose()
	if e != nil {
		return source, e
	}
	rec := func(kid []byte, pin [32]byte, purpose uint16) IssuerRecord {
		return IssuerRecord{KID: kid, PublicKey: pin, Purpose: purpose, SourceOperator: c.Route.Key.SourceOperator, Profile: c.Route.Key.Profile, Generation: 1, NotBefore: at - 1, ExpiresAt: at + 600}
	}
	issuers, e := NewStaticIssuerResolver([]IssuerRecord{rec(ready.ACPKID, ready.ACPKey, ap), rec(ready.EnrollmentKID, ready.EnrollmentKey, ep)})
	if e != nil {
		return source, e
	}
	var seq [2]uint64
	send := func(ix int, op string, owner [32]byte, code string, fp [32]byte, want string) (commissionedPairLiveEnrollmentReply, error) {
		var r commissionedPairLiveEnrollmentReply
		seq[ix]++
		cmd := commissionedPreEnrollOperatorCommand{Scope: ready.Scope, Principal: p.pins[ix], Sequence: seq[ix], Op: op, Owner: owner, Code: code, Fingerprint: fp}
		b, e := commissionedPreEnrollOperatorBytes(cmd)
		if e != nil {
			return r, e
		}
		defer clear(b)
		e = p.call("live_enrollment", commissionedLiveSourceControl{Command: cmd, Signature: ed25519.Sign(p.keys[ix], b)}, &r, 30*time.Second)
		if e == nil && (r.Reply.Op != want || r.Reply.Principal != p.pins[ix] || r.Reply.Sequence != seq[ix] || r.Reply.Scope != ready.Scope) {
			e = ErrBindingMismatch
		}
		return r, e
	}
	if _, e = send(0, "freeze", [32]byte{}, "", [32]byte{}, "rejected"); e != nil {
		return source, e
	}
	if len(p.heldClients) > 0 {
		t := p.heldTest
		pending := make([]DesktopLabPending, len(p.heldClients))
		for i, client := range p.heldClients {
			client.call(t, "check", struct{}{}, "not_enrolled")
			r := client.call(t, "pair", heldClientPairConfig{Endpoint: ready.Endpoint, TLS: ready.TLS, TLSKey: c.SourcePins[6], ACPKey: ready.ACPKey, EnrollmentKey: ready.EnrollmentKey, RouteIssuer: c.SourcePins[1], ClientCAs: ready.ClientCAs, Device: c.Devices[i], Route: c.Route, RouteKID: c.RouteKID}, "pending")
			if r.Pending == nil {
				return source, ErrBindingMismatch
			}
			pending[i] = *r.Pending
		}
		if _, e = send(1, "approve", c.Devices[0].ID, pending[0].Code, pending[0].Fingerprint, "rejected"); e != nil {
			return source, e
		}
		if _, e = send(0, "approve", c.Devices[1].ID, pending[0].Code, pending[0].Fingerprint, "rejected"); e != nil {
			return source, e
		}
		for i, client := range p.heldClients {
			if _, e = send(0, "approve", c.Devices[i].ID, pending[i].Code, pending[i].Fingerprint, "approved"); e != nil {
				return source, e
			}
			r := client.call(t, "complete", struct{}{}, "enrolled_no_access")
			if r.Device == nil || *r.Device != c.Devices[i] {
				return source, ErrBindingMismatch
			}
			client.call(t, "check", struct{}{}, "enrolled_no_access")
			if i == 0 {
				p.heldClients[1].call(t, "complete", struct{}{}, "pending")
			}
		}
	}
	for i, signer := range p.signers {
		cfg := HTTPRuntimeConfig{Provider: HTTPProviderConfig{Endpoint: ready.Endpoint, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, SourceOperator: c.Route.Key.SourceOperator, Profile: c.Route.Key.Profile, Signer: signer, ResultIssuers: issuers, RequestIDs: &runtimeRequestIDs{}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: now}, EnrollmentIssuers: issuers, EnrollmentStore: NewMemoryEnrollmentStateStore(), Floors: NewMemoryGenerationFloorStore(1024), Checkpoints: runtimeCheckpointVerifier{}, Observer: noopObserver{}}
		x, e := newDesktopLabHTTPExchange(cfg.Provider)
		if e != nil {
			return source, e
		}
		defer x.Close()
		controller, e := newDesktopEnrollmentController(cfg, ca, x)
		if e != nil {
			return source, e
		}
		defer controller.Close()
		pending, e := controller.RequestAccess(p.ctx)
		if e != nil {
			return source, e
		}
		if _, e = send(0, "approve", c.Devices[i].ID, pending.Code, pending.Fingerprint, "approved"); e != nil {
			return source, e
		}
		rt, dev, e := controller.CompleteEnrollment(p.ctx)
		if e != nil {
			return source, e
		}
		valid := !rt.Ready() && dev == c.Devices[i]
		rt.Close()
		controller.Close()
		x.Close()
		if !valid {
			return source, ErrBindingMismatch
		}
	}
	r, e := send(0, "freeze", [32]byte{}, "", [32]byte{}, "frozen")
	if e != nil {
		return source, e
	}
	if r.Ready == nil || r.Ready.Op != "source_ready" || r.Ready.ResultKey != c.SourcePins[4] || r.Ready.Issuer != c.SourcePins[1] || r.Ready.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || !commissionedReadyCertificate(r.Ready.TLS, c.SourcePins[6], "localhost") {
		return source, ErrBindingMismatch
	}
	p.scope = commissionedActiveScope(ready.Scope)
	return *r.Ready, nil
}
func (p *commissionedExternalLivePair) signed(c commissionedAdminCommand, ix int) (commissionedActiveAdminFrame, error) {
	c.Seq = p.seq + 1
	c.Profile = wirepeer.RoadmapAuthorityV3CommissionedProfileName
	f := commissionedActiveAdminFrame{Scope: p.scope, Principal: p.pins[ix], Command: c}
	b, e := commissionedActiveAdminBytes(f)
	if e != nil {
		return f, e
	}
	defer clear(b)
	f.Signature = ed25519.Sign(p.keys[ix], b)
	return f, nil
}
func (p *commissionedExternalLivePair) adminCall(c commissionedAdminCommand, ix int) (r commissionedAdminReply, e error) {
	f, e := p.signed(c, ix)
	if e != nil {
		return r, e
	}
	e = p.call("live_admin", f, &r, 8*time.Second)
	if e == nil {
		if r.Seq != f.Command.Seq || r.Profile != f.Command.Profile {
			return r, ErrBindingMismatch
		}
		p.seq++
	}
	return
}
func (p *commissionedExternalLivePair) Admin(c commissionedAdminCommand) (commissionedAdminReply, error) {
	if c.Op == "grant" && !p.checkedAuditor {
		// Audit-only status is permitted, but neither a signed audit close nor a
		// signed audit grant may stop the shared gateway or alter the source head.
		if p.auditClockTick {
			// The prior admin status was at or before this instant; force
			// the audit status to observe a genuinely later wall second.
			time.Sleep(time.Until(time.Unix(time.Now().Unix()+1, 0)) + 10*time.Millisecond)
		}
		r, e := p.adminCall(commissionedAdminCommand{Op: "status"}, 1)
		if e != nil || r.Op != "status" || r.Revision < c.ExpectedRevision || (p.auditClockTick && r.Revision == c.ExpectedRevision) {
			return commissionedAdminReply{}, ErrBindingMismatch
		}
		// Status itself can observe a later wall-clock second and advance the
		// signed source revision without a change of entitlement. Use the
		// verified current revision rather than a stale snapshot in this test.
		before := r
		c.ExpectedRevision = r.Revision
		f, e := p.signed(commissionedAdminCommand{Op: "exit"}, 1)
		if e != nil {
			return commissionedAdminReply{}, e
		}
		if p.held {
			var h commissionedPairCloseHeldReply
			e = p.call("close_live_held", f, &h, 8*time.Second)
			if h.HolderPin != ([32]byte{}) {
				return commissionedAdminReply{}, ErrBindingMismatch
			}
			r = h.Reply
		} else {
			e = p.call("close_live", f, &r, 8*time.Second)
		}
		if e != nil || r.Op != "rejected" {
			return commissionedAdminReply{}, ErrBindingMismatch
		}
		// Rejected audit close is not forwarded; the active sequence stays unchanged.
		r, e = p.adminCall(c, 1)
		if e != nil || r.Op != "rejected" {
			return commissionedAdminReply{}, ErrBindingMismatch
		}
		after, e := p.adminCall(commissionedAdminCommand{Op: "status"}, 1)
		if e != nil || after.Op != "status" || after.Revision < before.Revision || !slices.Equal(before.Rows, after.Rows) {
			return commissionedAdminReply{}, ErrBindingMismatch
		}
		c.ExpectedRevision = after.Revision
		p.checkedAuditor = true
	}
	return p.adminCall(c, 0)
}
func (p *commissionedExternalLivePair) Close() error {
	f, e := p.signed(commissionedAdminCommand{Op: "exit"}, 0)
	if e != nil {
		return e
	}
	var r commissionedAdminReply
	if p.held {
		var h commissionedPairCloseHeldReply
		if e = p.call("close_live_held", f, &h, 15*time.Second); e != nil {
			return e
		}
		if h.HolderPin == ([32]byte{}) {
			return ErrBindingMismatch
		}
		r, p.holderPin = h.Reply, h.HolderPin
	} else if e = p.call("close_live", f, &r, 15*time.Second); e != nil {
		return e
	}
	if r.Op != "bye" || r.Seq != f.Command.Seq || r.Profile != f.Command.Profile {
		return ErrBindingMismatch
	}
	p.child.in.Close()
	return p.child.wait(p.ctx)
}
func (p *commissionedExternalLivePair) Abort() {
	for _, k := range p.keys {
		clear(k)
	}
	p.commissionedExternalPair.Abort()
}
