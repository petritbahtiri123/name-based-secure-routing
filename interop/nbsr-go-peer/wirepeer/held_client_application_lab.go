//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

type HeldLabApplicationConfig struct {
	Endpoint string
	TLS      []byte
	TLSHash  [32]byte
	Route    RoadmapCommissionedRouteScope
}

// Public synthetic evidence only; never reveal the grant, proof or TLS key.
type HeldLabStreamIdentity struct {
	Session, Channel [16]byte
	Stream           uint64
}

type HeldLabApplication struct {
	config                                                HeldLabApplicationConfig
	gateway                                               *x509.Certificate
	leaf                                                  tls.Certificate
	proof                                                 ed25519.PrivateKey
	session                                               *TransportSession
	channel                                               *ServiceChannel
	original                                              stream64LabApplication
	ids                                                   HeldLabStreamIdentity
	used, opened, finished, additional, reset, mid, fresh bool
}

func NewHeldLabApplication(c HeldLabApplicationConfig, proof ed25519.PrivateKey) (*HeldLabApplication, error) {
	addr, e := netip.ParseAddrPort(c.Endpoint)
	s := c.Route
	if e != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() < 1024 || len(c.TLS) == 0 || len(c.TLS) > 4096 || sha256.Sum256(c.TLS) != c.TLSHash || len(proof) != ed25519.PrivateKeySize || s.Port < 1 || s.Port > 65535 {
		return nil, errLiveLab
	}
	for _, v := range []string{s.SourceOperator, s.SourceEdge, s.DestinationOperator, s.DestinationEdge, s.Service, s.IssuerKID} {
		if len(v) == 0 || len(v) > 128 {
			return nil, errLiveLab
		}
	}
	cert, e := x509.ParseCertificate(c.TLS)
	now := time.Now()
	if e != nil || cert.IsCA || cert.VerifyHostname(s.DestinationEdge) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, errLiveLab
	}
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
		return nil, errLiveLab
	}
	leaf, e := fixtureLeafUntil(s.SourceEdge, x509.ExtKeyUsageClientAuth, 4*time.Minute)
	if e != nil {
		return nil, e
	}
	return &HeldLabApplication{config: c, gateway: cert, leaf: leaf, proof: proof}, nil
}
func (a *HeldLabApplication) Leaf() []byte { return a.leaf.Leaf.Raw }
func validHeldTrace(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == id
}
func (a *HeldLabApplication) Open(ctx context.Context, wire []byte, issuer [32]byte, id string) (HeldLabStreamIdentity, error) {
	if a == nil || a.used || !validHeldTrace(id) {
		return HeldLabStreamIdentity{}, errLiveLab
	}
	a.used = true
	s := a.config.Route
	now := uint64(time.Now().Unix())
	a.ids.Session = randomFixtureID()
	a.ids.Channel = randomFixtureID()
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return HeldLabStreamIdentity{}, e
	}
	cfg := TransportSessionConfig{SessionID: a.ids.Session, HelloRequestID: randomFixtureID(), SourceOperator: s.SourceOperator, SourceEdge: s.SourceEdge, DestinationOperator: s.DestinationOperator, DestinationEdge: s.DestinationEdge, ClientNonce: nonce, ProofPublicKey: [32]byte(a.proof.Public().(ed25519.PublicKey)), NowUnix: now}
	ready := Readiness{Endpoint: a.config.Endpoint, ServerName: s.DestinationEdge, ALPN: ALPN, QUICVersion: QUICVersion, TLSVersion: TLSVersion}
	sess, e := DialTransportSessionPinnedLoopback(ctx, ready, cfg, a.leaf, a.gateway)
	if e != nil {
		return HeldLabStreamIdentity{}, e
	}
	a.session = sess
	ch, binding, e := sess.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: a.ids.Channel, ExactRouteGrant: wire, IssuerPublicKey: issuer, IssuerKID: []byte(s.IssuerKID), OpenedAt: now, SignProof: func(_ context.Context, p []byte) ([]byte, error) { return ed25519.Sign(a.proof, p), nil }})
	if e != nil || binding.ServiceIdentity != s.Service || uint64(binding.Port) != s.Port {
		return HeldLabStreamIdentity{}, errLiveLab
	}
	a.channel = ch
	a.original, e = stream64OpenEpoch(ctx, ch, 1, 0, s.Service, id)
	if e != nil {
		return HeldLabStreamIdentity{}, e
	}
	a.ids.Stream = uint64(a.original.raw.StreamID())
	a.opened = true
	return a.ids, nil
}

func (a *HeldLabApplication) Read(ctx context.Context) (HeldLabStreamIdentity, string, error) {
	if a == nil || !a.opened || a.finished {
		return HeldLabStreamIdentity{}, "", errLiveLab
	}
	deadline, ok := ctx.Deadline()
	bounded, bok := a.original.raw.(interface{ SetDeadline(time.Time) error })
	if !ok || !bok || bounded.SetDeadline(deadline) != nil {
		return HeldLabStreamIdentity{}, "", errLiveLab
	}
	var b [1]byte
	n, e := a.original.body.Read(b[:])
	var reset *quic.StreamError
	if n == 0 && errors.As(e, &reset) && reset.Remote {
		a.finished = true
		a.reset = true
		return a.ids, "remote_reset", nil
	}
	if n != 1 || (e != nil && e != io.EOF) {
		return HeldLabStreamIdentity{}, "", errLiveLab
	}
	if b[0] == 'M' {
		if a.mid {
			return HeldLabStreamIdentity{}, "", errLiveLab
		}
		a.mid = true
	}
	if b[0] == 'Q' {
		if !a.mid {
			return HeldLabStreamIdentity{}, "", errLiveLab
		}
		var end [1]byte
		if n, e := a.original.body.Read(end[:]); n != 0 || e != io.EOF {
			return HeldLabStreamIdentity{}, "", errLiveLab
		}
		a.finished = true
	}
	if b[0] != 'M' && b[0] != 'Q' {
		return HeldLabStreamIdentity{}, "", errLiveLab
	}
	return a.ids, string(b[:]), nil
}

func (a *HeldLabApplication) Denied(ctx context.Context) error {
	if a == nil || !a.opened || !a.finished || !a.reset || a.additional {
		return errLiveLab
	}
	a.additional = true
	return stream64Denied(ctx, a.channel, 63, 1, a.ids.Channel)
}
func (a *HeldLabApplication) Additional(ctx context.Context, id string) (HeldLabStreamIdentity, error) {
	if a == nil || !a.opened || !a.finished || a.reset || a.additional || !validHeldTrace(id) {
		return HeldLabStreamIdentity{}, errLiveLab
	}
	a.additional = true
	app, e := stream64OpenEpoch(ctx, a.channel, 1, 63, a.config.Route.Service, id)
	if e != nil {
		return HeldLabStreamIdentity{}, e
	}
	defer app.body.Close()
	got, e := io.ReadAll(io.LimitReader(app.body, 3))
	if e != nil || string(got) != "MQ" || uint64(app.raw.StreamID()) == a.ids.Stream {
		return HeldLabStreamIdentity{}, errLiveLab
	}
	ids := a.ids
	ids.Stream = uint64(app.raw.StreamID())
	return ids, nil
}
func (a *HeldLabApplication) Close() {
	if a == nil {
		return
	}
	if a.original.body != nil {
		_ = a.original.body.Close()
	}
	if a.session != nil {
		_ = a.session.Close()
	}
	if k, ok := a.leaf.PrivateKey.(ed25519.PrivateKey); ok {
		clear(k)
	}
}

// FreshDenied makes one new TLS attempt with the same revoked client leaf.
// The gateway must explicitly reject before the old grant can be presented;
// there is no retained wire grant, reconnection or fallback for normal use.
func (a *HeldLabApplication) FreshDenied(ctx context.Context) error {
	if a == nil || !a.opened || !a.reset || a.fresh {
		return errLiveLab
	}
	a.fresh = true
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	s := a.config.Route
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return e
	}
	cfg := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: s.SourceOperator, SourceEdge: s.SourceEdge, DestinationOperator: s.DestinationOperator, DestinationEdge: s.DestinationEdge, ClientNonce: nonce, ProofPublicKey: [32]byte(a.proof.Public().(ed25519.PublicKey)), NowUnix: uint64(time.Now().Unix())}
	ready := Readiness{Endpoint: a.config.Endpoint, ServerName: s.DestinationEdge, ALPN: ALPN, QUICVersion: QUICVersion, TLSVersion: TLSVersion}
	sess, e := DialTransportSessionPinnedLoopback(probe, ready, cfg, a.leaf, a.gateway)
	if sess != nil {
		_ = sess.Close()
		return errLiveLab
	}
	var tlsError *quic.TransportError
	if !errors.As(e, &tlsError) || !tlsError.Remote || probe.Err() != nil {
		return errLiveLab
	}
	// Same explicit remote TLS denial alerts as sharedACPDenied.
	switch uint64(tlsError.ErrorCode) {
	case 0x12a, 0x12b, 0x12c, 0x12d, 0x12e, 0x130, 0x174:
		return nil
	}
	return errLiveLab
}
