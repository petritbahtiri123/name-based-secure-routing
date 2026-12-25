//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/netip"
	"net/url"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedPairLiveEnrollmentReply struct {
	Reply commissionedLiveSourceReply
	Ready *commissionedSourceReady
}

func (p *commissionedPairLauncher) StartLiveSource(cfg commissionedLiveSourceBootstrap) (ready commissionedLiveSourceReady, result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.liveMode || !p.sourceConfigMatches(cfg.Source) || cfg.Admin == p.gatewayPins.TLS || cfg.Auditor == p.gatewayPins.TLS {
		return ready, ErrBindingMismatch
	}
	p.liveMode = true
	p.liveCfg = cfg
	defer func() {
		if result != nil {
			p.cancel()
		}
	}()
	op := "serve-live"
	if p.independent != nil {
		trust, e := commissionedIndependentRetentionConfig(cfg.Source.Route, p.sourcePins)
		if e != nil {
			return ready, e
		}
		if p.independent.HolderRoot != "" {
			h, e := newRetentionPairHolder(p.independent.HolderRoot, trust, p.sourceRoot, p.gatewayRoot, p.independent.Root)
			if e != nil {
				return ready, e
			}
			p.retention, e = startRetentionIndependentClientHeld(p.ctx, p.independent.Worker, p.independent.Root, trust, h, [32]byte{})
			if e != nil {
				return ready, e
			}
		} else {
			p.retention, e = startRetentionIndependentClient(p.ctx, p.independent.Worker, p.independent.Root, trust, retentionIndependentReply{})
		}
		if e != nil {
			return ready, e
		}
		p.watch(p.retention.child)
		op = "serve-live-independent"
	}
	if e := p.startSourceChildLocked(op, "", cfg); e != nil {
		return ready, e
	}
	if e := p.source.recv(p.ctx, &ready, commissionedSourceBootstrapMax, 20*time.Second); e != nil {
		return ready, e
	}
	if e := p.validateLiveSourceReady(cfg, ready); e != nil {
		return ready, e
	}
	p.liveScope = ready.Scope
	return ready, nil
}
func (p *commissionedPairLauncher) validateLiveSourceReady(cfg commissionedLiveSourceBootstrap, ready commissionedLiveSourceReady) error {
	pins := p.sourcePins
	ekid := sha256.Sum256(pins[5][:])
	akid := sha256.Sum256(pins[4][:])
	if ready.Op != "enrollment_ready" || ready.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || ready.Scope == ([32]byte{}) || ready.EnrollmentKey != pins[5] || ready.ACPKey != pins[4] || !bytes.Equal(ready.EnrollmentKID, ekid[:]) || !bytes.Equal(ready.ACPKID, akid[:]) || len(ready.ClientCAs) != len(cfg.Source.Devices) || !commissionedReadyCertificate(ready.TLS, pins[6], "localhost") {
		return ErrBindingMismatch
	}
	u, e := url.Parse(ready.Endpoint)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ErrBindingMismatch
	}
	a, e := netip.ParseAddrPort(u.Host)
	if e != nil || !a.Addr().Is4() || !a.Addr().IsLoopback() || a.Port() < 1024 {
		return ErrBindingMismatch
	}
	used := map[[32]byte]bool{}
	for _, k := range append(append(append([][32]byte{}, pins[:]...), cfg.Source.Public...), cfg.Admin, cfg.Auditor, p.gatewayPins.Receipt, p.gatewayPins.TLS) {
		used[k] = true
	}
	for _, der := range ready.ClientCAs {
		if len(der) == 0 || len(der) > 4096 {
			return ErrBindingMismatch
		}
		ca, e := x509.ParseCertificate(der)
		if e != nil {
			return ErrBindingMismatch
		}
		pub, ok := ca.PublicKey.(ed25519.PublicKey)
		now := time.Now()
		if !ok || len(pub) != 32 || used[[32]byte(pub)] || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(ca.NotBefore) || now.After(ca.NotAfter) || ca.CheckSignature(ca.SignatureAlgorithm, ca.RawTBSCertificate, ca.Signature) != nil {
			return ErrBindingMismatch
		}
		used[[32]byte(pub)] = true
	}
	return nil
}
func (p *commissionedPairLauncher) LiveEnrollment(c commissionedLiveSourceControl) (r commissionedPairLiveEnrollmentReply, result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.liveMode || p.source == nil || p.sourceReady || p.ctx.Err() != nil || p.closing.Load() || c.Command.Scope != p.liveScope {
		return r, ErrInvalidAuthority
	}
	// Source independently authenticates exact signed proof and its per-role
	// sequence; the supervisor only forwards and verifies exact reply binding.
	defer func() {
		if result != nil {
			p.cancel()
		}
	}()
	if e := p.source.send(p.ctx, c, commissionedAdminMaxLine); e != nil {
		return r, e
	}
	if e := p.source.recv(p.ctx, &r.Reply, commissionedAdminMaxLine, 8*time.Second); e != nil {
		return r, e
	}
	a := r.Reply
	if a.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || a.Principal != c.Command.Principal || a.Scope != p.liveScope || a.Sequence != c.Command.Sequence {
		return r, ErrBindingMismatch
	}
	if a.Op == "rejected" {
		return r, nil
	}
	if c.Command.Principal != p.liveCfg.Admin {
		return r, ErrBindingMismatch
	}
	if a.Op == "approved" && c.Command.Op == "approve" {
		return r, nil
	}
	if a.Op != "frozen" || c.Command.Op != "freeze" {
		return r, ErrBindingMismatch
	}
	var ready commissionedSourceReady
	if e := p.source.recv(p.ctx, &ready, commissionedSourceBootstrapMax, 25*time.Second); e != nil {
		return r, e
	}
	if e := p.validateSourceReady(p.liveCfg.Source, ready); e != nil {
		return r, e
	}
	p.sourceReady = true
	r.Ready = &ready
	return r, nil
}
func (p *commissionedPairLauncher) liveAdminLocked(f commissionedActiveAdminFrame) (r commissionedAdminReply, result error) {
	if !p.liveMode || !p.sourceReady || !p.gatewayReady || p.ctx.Err() != nil {
		return r, ErrInvalidAuthority
	}
	role, e := verifyCommissionedActiveAdmin(f, commissionedActiveScope(p.liveScope), [2][32]byte{p.liveCfg.Admin, p.liveCfg.Auditor}, p.source.seq+1)
	if e != nil {
		return r, e
	}
	q := f.Command
	expected := map[string][]string{"status": {"status"}, "grant": {"grant_applied"}, "revoke": {"revocation_pending", "revoked"}, "exit": {"bye"}}[q.Op]
	if len(expected) == 0 {
		return r, ErrBindingMismatch
	}
	p.source.seq++
	defer func() {
		if result != nil {
			p.cancel()
		}
	}()
	if e = p.source.send(p.ctx, f, commissionedAdminMaxLine); e != nil {
		return r, e
	}
	if e = p.source.recv(p.ctx, &r, commissionedGatewayMaxLine, 5*time.Second); e != nil {
		return r, e
	}
	if r.Seq != q.Seq || r.Profile != q.Profile || len(r.Rows) > 32 {
		return r, ErrBindingMismatch
	}
	if r.Op == "rejected" {
		return r, nil
	}
	if role == "auditor" && q.Op != "status" {
		return r, ErrBindingMismatch
	}
	for _, op := range expected {
		if r.Op == op {
			return r, nil
		}
	}
	return r, ErrBindingMismatch
}
func (p *commissionedPairLauncher) LiveAdmin(f commissionedActiveAdminFrame) (commissionedAdminReply, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing.Load() {
		return commissionedAdminReply{}, ErrInvalidAuthority
	}
	if f.Command.Op == "exit" && f.Principal == p.liveCfg.Admin {
		return commissionedAdminReply{}, ErrInvalidAuthority
	}
	return p.liveAdminLocked(f)
}
func (p *commissionedPairLauncher) CloseLive(f commissionedActiveAdminFrame) (commissionedAdminReply, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.liveMode || !p.sourceReady || !p.gatewayReady || p.ctx.Err() != nil || p.closing.Load() {
		return commissionedAdminReply{}, ErrInvalidAuthority
	}
	c := f.Command
	role, e := verifyCommissionedActiveAdmin(f, commissionedActiveScope(p.liveScope), [2][32]byte{p.liveCfg.Admin, p.liveCfg.Auditor}, p.source.seq+1)
	if e != nil || role != "admin" || c.Op != "exit" || c.Owner != ([32]byte{}) || c.Service != "" || c.TTLSeconds != 0 || c.ExpectedRevision != 0 {
		return commissionedAdminReply{Profile: c.Profile, Seq: c.Seq, Op: "rejected"}, nil
	}
	// Neither invalid signature nor a signed auditor exit reaches the gateway.
	p.closing.Store(true)
	defer p.cancel()
	if _, e = p.gatewayLocked(commissionedGatewaySupervisorCommand{Op: "exit"}, "bye"); e != nil {
		return commissionedAdminReply{}, e
	}
	if e = p.gateway.wait(p.ctx); e != nil {
		return commissionedAdminReply{}, e
	}
	r, e := p.liveAdminLocked(f)
	if e != nil || r.Op != "bye" {
		return r, errors.Join(ErrBindingMismatch, e)
	}
	if e = p.source.wait(p.ctx); e != nil {
		return r, e
	}
	if p.retentionDone != nil {
		select {
		case e = <-p.retentionDone:
			p.retentionDone = nil
			if e != nil {
				return r, e
			}
		case <-p.ctx.Done():
			return r, p.ctx.Err()
		}
		if e = p.retention.close(p.ctx); e != nil {
			return r, e
		}
	}
	return r, nil
}
