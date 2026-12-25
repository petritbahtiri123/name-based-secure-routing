//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Explicit route and transport parameters for the commissioned laboratory
// gateway. The roster, policy and route scope are already signed by source.
type RoadmapCommissionedRouteScope struct {
	SourceOperator, SourceEdge, DestinationOperator, DestinationEdge, Service, IssuerKID string
	Port                                                                                 uint64
}

func (s RoadmapCommissionedRouteScope) internal() ingressRouteScope {
	return ingressRouteScope{s.SourceOperator, s.SourceEdge, s.DestinationOperator, s.DestinationEdge, s.Service, s.IssuerKID, s.Port}
}

type RoadmapCommissionedGatewayConfig struct {
	StateDirectory       string // fresh, private, existing authority-v3 directory
	Profile              RoadmapAuthorityV3Profile
	Commission           RoadmapAuthorityV3Commission
	Floor                RoadmapACPRetentionFloorV2
	GatewayKey           ed25519.PrivateKey // opened only inside gateway role
	Route                RoadmapCommissionedRouteScope
	Listen, Origin       netip.AddrPort // loopback only
	TLS                  tls.Certificate
	TLSCertificateSHA256 [32]byte
	Trace                func(*http.Request) (string, bool) // optional isolated application evidence
}

type RoadmapCommissionedSignedRenewal = renewalLabSignedRequest
type RoadmapCommissionedSourceConfirm = authorityV3SourceConfirm

// Owns one actual QUIC listener and its one authoritative durable gateway
// state. No test-generated client or origin, no auto-enrollment or restart.
type RoadmapCommissionedGateway struct {
	mu        sync.Mutex
	active    sync.WaitGroup
	closed    bool
	closeDone chan struct{}
	closeErr  error
	ctx       context.Context
	cancel    context.CancelFunc
	gate      *liveLabGate
	listener  *liveGatewayFixture
	key       ed25519.PrivateKey
}

func commissionedRouteValid(s RoadmapCommissionedRouteScope, p RoadmapAuthorityV3Profile) bool {
	if s.SourceOperator != p.SourceOperator || s.Service != p.Service || s.Port < 1 || s.Port > 65535 || coldScopeDigest(s.internal()) != p.GatewayScope {
		return false
	}
	for _, v := range []string{s.SourceOperator, s.SourceEdge, s.DestinationOperator, s.DestinationEdge, s.Service, s.IssuerKID} {
		if len(v) == 0 || len(v) > 128 {
			return false
		}
	}
	return true
}

func commissionedGatewayTLS(c tls.Certificate, pin [32]byte, scope RoadmapCommissionedRouteScope, now time.Time) (tls.Certificate, error) {
	if len(c.Certificate) != 1 || len(c.Certificate[0]) == 0 || len(c.Certificate[0]) > 4096 || sha256.Sum256(c.Certificate[0]) != pin {
		return tls.Certificate{}, errLiveLab
	}
	der := bytes.Clone(c.Certificate[0])
	leaf, e := x509.ParseCertificate(der)
	if e != nil || leaf.IsCA || leaf.VerifyHostname(scope.DestinationEdge) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, errLiveLab
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	signer, okSigner := c.PrivateKey.(ed25519.PrivateKey)
	if !ok || !okSigner {
		return tls.Certificate{}, errLiveLab
	}
	if len(signer) != ed25519.PrivateKeySize {
		return tls.Certificate{}, errLiveLab
	}
	signing, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(signing, pub) {
		return tls.Certificate{}, errLiveLab
	}
	server := false
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageServerAuth {
			server = true
		}
	}
	if !server {
		return tls.Certificate{}, errLiveLab
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: leaf}, nil
}

// Verify all launch scope and the signed empty roster before opening any
// listener. Existing state is never interpreted as a fresh installation.
func StartRoadmapCommissionedGateway(ctx context.Context, c RoadmapCommissionedGatewayConfig) (*RoadmapCommissionedGateway, error) {
	p := c.Profile
	if ctx == nil || ctx.Err() != nil || p.Version != authorityV3CommissionedProfileName || !commissionedRouteValid(c.Route, p) || !c.Listen.IsValid() || !c.Listen.Addr().Is4() || !c.Listen.Addr().IsLoopback() || (c.Listen.Port() != 0 && c.Listen.Port() < 1024) || !c.Origin.IsValid() || !c.Origin.Addr().Is4() || !c.Origin.Addr().IsLoopback() || c.Origin.Port() < 1024 || len(c.GatewayKey) != ed25519.PrivateKeySize || [32]byte(c.GatewayKey.Public().(ed25519.PublicKey)) != p.Gateway || !filepath.IsAbs(c.StateDirectory) || filepath.Clean(c.StateDirectory) != c.StateDirectory || filepath.Base(c.StateDirectory) != "authority-v3" || !coldOwnedDir(c.StateDirectory) {
		return nil, errLiveLab
	}
	if _, e := authorityV3ProfilePin(p); e != nil {
		return nil, e
	}
	f, e := os.Open(c.StateDirectory)
	if e != nil {
		return nil, e
	}
	names, e := f.Readdirnames(1)
	f.Close()
	if len(names) != 0 || !errors.Is(e, io.EOF) {
		return nil, errLiveLab
	}
	server, e := commissionedGatewayTLS(c.TLS, c.TLSCertificateSHA256, c.Route, time.Now())
	if e != nil {
		return nil, e
	}
	key := bytes.Clone(c.GatewayKey)
	success := false
	defer func() {
		if !success {
			clear(key)
		}
	}()
	store := authorityV3Store{Dir: c.StateDirectory}
	pin, e := store.provisionCommissioned(p, c.Commission, c.Floor, key)
	if e != nil {
		return nil, e
	}
	scope := c.Route.internal()
	gate := &liveLabGate{installation: p.Installation, operator: ed25519.PublicKey(bytes.Clone(p.Operator[:])), capacity: int(p.OwnerCount), commissioned: &scope, authorityV3Renewal: &authorityV3RenewableGate{Store: store, Profile: p, Key: key}}
	if e = gate.installAuthorityV3Commissioned(store, p, pin); e != nil {
		return nil, e
	}
	runtimeCtx, cancel := context.WithCancel(ctx)
	gateway, e := bindLiveGatewayAt(runtimeCtx, gate, c.Listen, server, p.Issuer, c.Origin, c.Trace)
	if e != nil {
		cancel()
		return nil, e
	}
	success = true
	return &RoadmapCommissionedGateway{ctx: runtimeCtx, cancel: cancel, gate: gate, listener: gateway, key: key, closeDone: make(chan struct{})}, nil
}

func (g *RoadmapCommissionedGateway) begin() (func(), error) {
	if g == nil {
		return nil, errLiveLab
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.ctx.Err() != nil {
		return nil, errLiveLab
	}
	g.active.Add(1)
	return g.active.Done, nil
}

func (g *RoadmapCommissionedGateway) Endpoint() (netip.AddrPort, error) {
	done, e := g.begin()
	if e != nil {
		return netip.AddrPort{}, e
	}
	defer done()
	return netip.ParseAddrPort(g.listener.listener.Addr().String())
}

// The current head and a row are control metadata only, not a grant.
func (g *RoadmapCommissionedGateway) Head(owner [32]byte) ([32]byte, uint64, RoadmapAuthorityV3Row, error) {
	done, e := g.begin()
	if e != nil {
		return [32]byte{}, 0, RoadmapAuthorityV3Row{}, e
	}
	defer done()
	g.gate.mu.Lock()
	defer g.gate.mu.Unlock()
	st := g.gate.authorityV3Live
	i := authorityV3Index(st.Profile, owner)
	if i < 0 {
		return [32]byte{}, 0, RoadmapAuthorityV3Row{}, errLiveLab
	}
	return st.Pin, st.State.Revision, st.State.rows()[i], nil
}

// PrepareFirst verifies the candidate, derives rather than trusts its row,
// and returns the exact current predecessor. It does not authorize traffic;
// the source must sign the row and ApplyFirst must verify the resulting CAS.
func (g *RoadmapCommissionedGateway) PrepareFirst(owner, proof [32]byte, leaf, wire []byte, hard uint64) ([32]byte, RoadmapAuthorityV3Row, error) {
	var zero [32]byte
	var row RoadmapAuthorityV3Row
	done, e := g.begin()
	if e != nil {
		return zero, row, e
	}
	defer done()
	if owner == zero || proof == zero || len(leaf) == 0 || len(leaf) > 4096 || len(wire) == 0 || len(wire) > renewalLabMaxBody {
		return zero, row, errLiveLab
	}
	p := g.gate.authorityV3Renewal.Profile
	scope := g.gate.routeScope()
	now := time.Now()
	cert, e := x509.ParseCertificate(leaf)
	if e != nil || cert.IsCA || cert.VerifyHostname(scope.sourceEdge) != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || hard > uint64(cert.NotAfter.Unix()) {
		return zero, row, errLiveLab
	}
	grant, e := verifyACPCandidate(wire, ed25519.PublicKey(p.Issuer[:]), scope, p.Policy, proof, now)
	if e != nil || hard <= grant.ExpiresAt {
		return zero, row, errLiveLab
	}
	row = RoadmapAuthorityV3Row{Owner: owner, Device: sha256.Sum256(leaf), Proof: proof, Current: grant.Digest, Generation: 1, Deadline: int64(grant.ExpiresAt), HardDeadline: int64(hard)}
	g.gate.mu.Lock()
	defer g.gate.mu.Unlock()
	st := g.gate.authorityV3Live
	i := authorityV3Index(p, owner)
	if st == nil || i < 0 || !authorityV3Placeholder(p, st.State.rows()[i]) || g.gate.pins[row.Device].Leaf != nil {
		return zero, RoadmapAuthorityV3Row{}, errLiveLab
	}
	return st.Pin, row, nil
}

// Apply the source-signed proof to the exact existing leaf and route grant.
// The caller provides proof, not authority to grant; the existing CAS verifies
// the source signature, scope, digest and predecessor before adding one owner.
func (g *RoadmapCommissionedGateway) ApplyFirst(proof RoadmapAuthorityV3FirstGrant, f RoadmapACPRetentionFloorV2, leaf, wire []byte) error {
	done, e := g.begin()
	if e != nil {
		return e
	}
	defer done()
	if len(leaf) == 0 || len(leaf) > 4096 || len(wire) == 0 || len(wire) > renewalLabMaxBody {
		return errLiveLab
	}
	row := proof.Body.Row
	owner := row.Owner
	b := liveBinding{Leaf: bytes.Clone(leaf), Proof: row.Proof, Digest: row.Current, Expires: row.Deadline, ACPOwner: &owner}
	return g.gate.issueAuthorityV3Commissioned(proof, f, authorityV3LiveArtifact{Binding: b, Grant: bytes.Clone(wire)})
}

// Only the frozen signed renewal request and source proof are accepted.
func (g *RoadmapCommissionedGateway) Renew(ctx context.Context, peer [32]byte, signed RoadmapCommissionedSignedRenewal, wire []byte, source RoadmapCommissionedSourceConfirm) (RoadmapAuthorityV3Outcome, error) {
	done, e := g.begin()
	if e != nil {
		return RoadmapAuthorityV3Outcome{}, e
	}
	defer done()
	if ctx == nil || ctx.Err() != nil || source == nil || len(wire) == 0 || len(wire) > renewalLabMaxBody {
		return RoadmapAuthorityV3Outcome{}, errLiveLab
	}
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(g.ctx, cancel)
	defer stop()
	return g.gate.renewAuthorityV3(child, peer, signed, bytes.Clone(wire), source)
}

// ValidateTerminal is a read-only preflight for the trusted supervisor. The
// actual ApplyTerminal still revalidates and performs the authoritative CAS.
func (g *RoadmapCommissionedGateway) ValidateTerminal(t RoadmapAuthorityV3Terminal) error {
	done, e := g.begin()
	if e != nil {
		return e
	}
	defer done()
	g.gate.mu.Lock()
	defer g.gate.mu.Unlock()
	current := g.gate.authorityV3Live
	if current == nil {
		return errLiveLab
	}
	b := t.Body
	st, p := current.State, current.Profile
	i := authorityV3Index(p, b.Owner)
	next, ok := compactRevisionAdvance(st.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, true)
	if i < 0 || !ok || b.Profile != st.Profile || b.Prior != current.Pin || b.Revision != next || st.rows()[i].Terminal || b.Current != st.rows()[i].Current || b.Pending != st.rows()[i].Pending.Successor || !authorityV3Verify(authorityV3TerminalDomain, b, t.Signature, p.Operator, renewalLabMaxBody) {
		return errLiveLab
	}
	return nil
}

// The gateway cannot mint operator authority: this requires a pre-signed
// terminal intent, verified by the existing exact-owner cancellation/CAS.
func (g *RoadmapCommissionedGateway) ApplyTerminal(t RoadmapAuthorityV3Terminal) error {
	done, e := g.begin()
	if e != nil {
		return e
	}
	defer done()
	return g.gate.revokeAuthorityV3(t)
}

func (g *RoadmapCommissionedGateway) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		<-g.closeDone
		return g.closeErr
	}
	g.closed = true
	g.cancel()
	g.mu.Unlock()
	// No lifecycle lock is held during control operations or network I/O.
	g.active.Wait()
	g.closeErr = g.listener.close()
	clear(g.key)
	close(g.closeDone)
	return g.closeErr
}
