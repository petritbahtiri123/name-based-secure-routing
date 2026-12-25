//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// This opt-in, synthetic fixture owns its loopback listener, origin and keys.
// It is not a deployment authority or a general-purpose enrollment service.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

const liveLabTag = "NBSR isolated enrollment policy v1\x00"
const liveEnrollTag = "NBSR isolated enrollment proof v1\x00"

var errLiveLab = errors.New("isolated enrollment check failed")

type liveBinding struct {
	Leaf          []byte
	Proof, Digest [32]byte
	// Optional only for the explicit multi-client lab profile. Legacy signed JSON stays unchanged.
	Expires  int64     `json:",omitempty"`
	ACPOwner *[32]byte `json:",omitempty"` // only commissioned ACP lab; nil keeps legacy bytes
}
type liveSnapshot struct {
	Installation [16]byte
	Service      string
	Revision     uint64
	Expires      int64
	Routes       []liveBinding
	Recovery     *[16]byte `json:",omitempty"` // opt-in cold lab only; legacy bytes unchanged
}
type liveLabGate struct {
	mu                  sync.Mutex
	installation        [16]byte
	operator            ed25519.PublicKey
	revision            uint64
	checksum            [32]byte
	expiry              time.Time
	pins                map[[32]byte]liveBinding
	active              map[[32]byte]map[*context.CancelFunc]bool
	floor               string
	capacity            int // zero retains the legacy two-route profile
	retired             map[[32]byte]bool
	renewal             *splitMultiAuthority                // explicitly enabled only by newSplitMultiRenewalAuthority
	withdrawalSigner    ed25519.PrivateKey                  // independently provisioned, optional in-process receipt lab
	withdrawalPending   *withdrawalLabIntent                // one prepared decision, consumed once
	commissioned        *ingressRouteScope                  // immutable explicit shared ACP lab scope
	acpSuccessorPending *acpSuccessorDecision               // one exact prepared decision, consumed once
	acpWithdrawalV2     map[[32]byte]acpWithdrawalV2Pending // opt-in local evidence only
	authorityV3Renewal  *authorityV3RenewableGate           // optional immutable loopback-only runtime
	authorityV3Live     *authorityV3LiveGate                // opt-in independent static V3 authorization
	compactAdmissionV3  *compactV3AdmissionGate             // explicit opt-in, bounded in-memory verified authority
	acpAdmissionV2      map[[32]byte]acpSuccessorDecision   // exact opt-in provisional admission fences
	acpLineagePending   *acpLineagePreview                  // exact original lease and candidate, consumed once
	cold                *coldJournal                        // explicit non-renewable cold restart lab profile
}

func readLiveLabFloor(dir string) (uint64, [32]byte, error) {
	return readLiveLabFloorBounded(dir, 4)
}

const splitMultiMaxRevisions = 256
const splitMultiActivePerDevice = 4

func readLiveLabFloorBounded(dir string, limit int) (uint64, [32]byte, error) {
	var digest [32]byte
	rows, err := os.ReadDir(dir)
	if err != nil || limit < 1 || limit > splitMultiMaxRevisions || len(rows) == 0 || len(rows) > limit {
		return 0, digest, errLiveLab
	}
	var highest uint64
	for _, row := range rows {
		rev, e := strconv.ParseUint(row.Name(), 10, 64)
		fi, statErr := row.Info()
		if e != nil || rev == 0 || strconv.FormatUint(rev, 10) != row.Name() || statErr != nil ||
			!fi.Mode().IsRegular() || fi.Size() != 32 {
			return 0, digest, errLiveLab
		}
		if rev > highest {
			value, e := os.ReadFile(filepath.Join(dir, row.Name()))
			if e != nil || len(value) != len(digest) {
				return 0, digest, errLiveLab
			}
			highest = rev
			copy(digest[:], value)
		}
	}
	return highest, digest, nil
}

func (g *liveLabGate) routeScope() ingressRouteScope {
	if g.commissioned != nil {
		return *g.commissioned
	}
	return (ingressPolicy{}).routeScope()
}

func sameLiveOwner(a, b *[32]byte) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func (g *liveLabGate) apply(s liveSnapshot, signature []byte) error {
	capacity := 2
	multi := g.capacity != 0
	if multi {
		if g.capacity < 2 || g.capacity > splitMultiMaxDevices || s.Revision > splitMultiMaxRevisions {
			return errLiveLab
		}
		capacity = g.capacity
	}
	now := time.Now()
	raw, err := json.Marshal(s)
	if err != nil || !ed25519.Verify(g.operator, append([]byte(liveLabTag), raw...), signature) ||
		s.Installation != g.installation || s.Service != g.routeScope().service || len(s.Routes) > capacity ||
		s.Revision == 0 || s.Expires <= now.Unix() || s.Expires > now.Add(4*time.Minute).Unix() {
		return errLiveLab
	}
	next := make(map[[32]byte]liveBinding, len(s.Routes))
	seen := make(map[[32]byte]bool, len(s.Routes))
	proofs := make(map[[32]byte]bool, len(s.Routes))
	byDigest := make(map[[32]byte]liveBinding, len(s.Routes))
	owners := make(map[[32]byte]bool, len(s.Routes))
	for _, b := range s.Routes {
		leaf, e := x509.ParseCertificate(b.Leaf)
		key := sha256.Sum256(b.Leaf)
		if e != nil || leaf.IsCA || leaf.VerifyHostname(g.routeScope().sourceEdge) != nil || len(b.Leaf) > 4096 ||
			b.Proof == ([32]byte{}) || b.Digest == ([32]byte{}) || next[key].Leaf != nil || seen[b.Digest] {
			return errLiveLab
		}
		if multi && (proofs[b.Proof] || b.Expires <= now.Unix() || b.Expires > s.Expires || b.Expires > leaf.NotAfter.Unix()) {
			return errLiveLab
		}
		if !multi && b.Expires != 0 {
			return errLiveLab
		}
		if g.commissioned != nil {
			if !multi || b.ACPOwner == nil || *b.ACPOwner == ([32]byte{}) || owners[*b.ACPOwner] {
				return errLiveLab
			}
			owner := *b.ACPOwner
			owners[owner] = true
			b.ACPOwner = &owner
		} else if b.ACPOwner != nil {
			return errLiveLab
		}
		seen[b.Digest], proofs[b.Proof] = true, true
		b.Leaf = append([]byte(nil), b.Leaf...)
		next[key], byDigest[b.Digest] = b, b
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authorityV3Live != nil || g.authorityV3Renewal != nil {
		return errLiveLab
	}
	sum := sha256.Sum256(raw)
	if g.checkColdApplyLocked(s, next) != nil {
		return errLiveLab
	}
	if s.Revision < g.revision || (s.Revision == g.revision && sum != g.checksum) {
		return errLiveLab
	}
	// A grant digest remains bound to exactly the original verified identity/expiry.
	// Retired grants cannot be revived even by a higher signed lab policy revision.
	if multi {
		if s.Revision > g.revision+1 {
			return errLiveLab
		}
		for _, row := range next {
			if g.retired[row.Digest] || row.Expires <= time.Now().Unix() {
				return errLiveLab
			}
		}
		for _, old := range g.pins {
			if row, ok := byDigest[old.Digest]; ok && (row.Proof != old.Proof || !bytes.Equal(row.Leaf, old.Leaf) || row.Expires != old.Expires || !sameLiveOwner(row.ACPOwner, old.ACPOwner)) {
				return errLiveLab
			}
		}
	}
	// Validate the full pending-owner view before any durable mutation. The
	// optional fence is installed atomically with the provisional pin; it
	// is not derived from or cleared by the ephemeral receipt preview.
	var candidateFence *acpSuccessorDecision
	if g.acpAdmissionV2 != nil {
		for owner, d := range g.acpAdmissionV2 {
			for _, b := range next {
				if b.ACPOwner != nil && *b.ACPOwner == owner &&
					(sha256.Sum256(b.Leaf) != d.Request.Device || b.Proof != d.Request.Proof || b.Digest != d.Successor || b.Expires != d.Deadline) {
					return errLiveLab
				}
			}
		}
		if d := g.acpSuccessorPending; d != nil && s.Revision > g.revision {
			pin, ok := next[d.Request.Device]
			_, exists := g.acpAdmissionV2[d.Owner]
			if exists || len(g.acpAdmissionV2) >= g.capacity || !ok || pin.ACPOwner == nil || *pin.ACPOwner != d.Owner || pin.Digest != d.Successor || pin.Proof != d.Request.Proof || pin.Expires != d.Deadline || d.Revision != s.Revision {
				return errLiveLab
			}
			copy := *d
			candidateFence = &copy
		}
	}
	if !g.compactApplyV3Locked(next, candidateFence) {
		return errLiveLab
	}
	if s.Revision > g.revision {
		// Keep the floor separate from policy snapshots, inside the owned test directory.
		marker := filepath.Join(g.floor, strconv.FormatUint(s.Revision, 10))
		f, e := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			g.failColdLocked()
			return e
		}
		_, write := f.Write(sum[:])
		if e = errors.Join(write, f.Sync(), f.Close()); e != nil {
			g.failColdLocked()
			return e
		}
		g.revision, g.checksum = s.Revision, sum
		if e = g.saveColdLocked(next, seen); e != nil {
			g.failColdLocked()
			return e
		}
	}
	if multi {
		if g.retired == nil {
			g.retired = make(map[[32]byte]bool)
		}
		for _, old := range g.pins {
			if !seen[old.Digest] {
				g.retired[old.Digest] = true
			}
		}
	}
	// Only a successfully applied removal may erase a provisional fence.
	if g.acpAdmissionV2 != nil {
		for owner := range g.acpAdmissionV2 {
			if !owners[owner] {
				delete(g.acpAdmissionV2, owner)
			}
		}
		if candidateFence != nil {
			g.acpAdmissionV2[candidateFence.Owner] = *candidateFence
		}
	}
	if g.compactAdmissionV3 != nil {
		for _, old := range g.pins {
			if old.ACPOwner != nil && !owners[*old.ACPOwner] {
				g.compactAdmissionV3.remove(*old.ACPOwner)
			}
		}
	}
	g.pins, g.expiry = next, time.Unix(s.Expires, 0)
	g.consumeColdAdmissionsLocked()
	for digest, active := range g.active {
		if !seen[digest] {
			for cancel := range active {
				(*cancel)()
			}
			delete(g.active, digest)
		}
	}
	return nil
}

// bindingDeadlineLocked never extends a device's existing grant expiry.
func (g *liveLabGate) bindingDeadlineLocked(row liveBinding) time.Time {
	if g.capacity != 0 {
		return time.Unix(row.Expires, 0)
	}
	return g.expiry
}

func (g *liveLabGate) pool() *x509.CertPool {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := x509.NewCertPool()
	if time.Now().Before(g.expiry) {
		for _, row := range g.pins {
			if cert, err := x509.ParseCertificate(row.Leaf); err == nil && !g.pendingACPAdmissionV2Locked(row) && g.compactPermitsV3Locked(row) && g.authorityV3StaticPermitsLocked(row) && time.Now().Before(g.bindingDeadlineLocked(row)) {
				p.AddCert(cert)
			}
		}
	}
	return p
}
func (g *liveLabGate) authorize(ctx context.Context, der []byte) (liveBinding, context.Context, func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	pin, ok := g.pins[sha256.Sum256(der)]
	if !ok || g.pendingACPAdmissionV2Locked(pin) || !g.compactPermitsV3Locked(pin) || !g.authorityV3StaticPermitsLocked(pin) || !time.Now().Before(g.expiry) || !time.Now().Before(g.bindingDeadlineLocked(pin)) || (g.capacity != 0 && len(g.active[pin.Digest]) >= splitMultiActivePerDevice) {
		return liveBinding{}, nil, nil, false
	}
	if g.active == nil {
		g.active = make(map[[32]byte]map[*context.CancelFunc]bool)
	}
	bound, cancel := context.WithDeadline(ctx, g.bindingDeadlineLocked(pin))
	token := &cancel
	if g.active[pin.Digest] == nil {
		g.active[pin.Digest] = make(map[*context.CancelFunc]bool)
	}
	g.active[pin.Digest][token] = true
	return pin, bound, func() {
		cancel()
		g.mu.Lock()
		delete(g.active[pin.Digest], token)
		if len(g.active[pin.Digest]) == 0 {
			delete(g.active, pin.Digest)
		}
		g.mu.Unlock()
	}, true
}
func (g *liveLabGate) permits(digest [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !time.Now().Before(g.expiry) {
		return false
	}
	for _, p := range g.pins {
		if p.Digest == digest && !g.pendingACPAdmissionV2Locked(p) && g.compactPermitsV3Locked(p) && g.authorityV3StaticPermitsLocked(p) && time.Now().Before(g.bindingDeadlineLocked(p)) {
			return true
		}
	}
	return false
}

type liveClientFixture struct {
	tls    tls.Certificate
	proof  ed25519.PrivateKey // stays with the simulated device
	ready  Readiness
	client *RoadmapRuntimeClient
}

func makeLiveClient(root, label string, server tls.Certificate) (*liveClientFixture, error) {
	return makeLiveClientUntil(root, label, server, time.Minute)
}
func makeLiveClientUntil(root, label string, server tls.Certificate, lifetime time.Duration) (*liveClientFixture, error) {
	return makeLiveClientForScope(root, label, server, lifetime, (ingressPolicy{}).routeScope())
}
func makeLiveClientForScope(root, label string, server tls.Certificate, lifetime time.Duration, scope ingressRouteScope) (*liveClientFixture, error) {
	c, err := fixtureLeafUntil(scope.sourceEdge, x509.ExtKeyUsageClientAuth, lifetime)
	if err != nil {
		return nil, err
	}
	_, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(root, label)
	if err = os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	r := Readiness{ServerName: scope.destinationEdge, ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion,
		CADER: filepath.Join(dir, "peer.der"), ClientCertDER: filepath.Join(dir, "device.der"), ClientKeyDER: filepath.Join(dir, "device-key.der")}
	for f, b := range map[string][]byte{r.CADER: server.Certificate[0], r.ClientCertDER: c.Certificate[0], r.ClientKeyDER: key} {
		if e := os.WriteFile(f, b, 0600); e != nil {
			return nil, e
		}
	}
	return &liveClientFixture{tls: c, proof: proof, ready: r}, nil
}
func (c *liveClientFixture) public() [32]byte { return [32]byte(c.proof.Public().(ed25519.PublicKey)) }
func (c *liveClientFixture) makeGrant(address string, key ed25519.PrivateKey) (liveBinding, error) {
	pub := c.public()
	p, wire, err := issueIngressWithFixtureSigner(uint64(time.Now().Unix()), pub[:], 180, key)
	if err != nil {
		return liveBinding{}, err
	}
	r := c.ready
	r.Endpoint = address
	c.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: serviceName}, Transport: &roadmapEndpoint{
		scope: p.routeScope(), ready: r, policy: p, wire: wire, proof: c.proof, cert: c.tls.Leaf,
	}}
	return liveBinding{Leaf: c.tls.Leaf.Raw, Proof: pub, Digest: p.digest}, nil
}

type liveLabPairing struct {
	leaf             []byte
	proof            [32]byte
	challenge        [16]byte
	codeHash         [32]byte
	signature        []byte
	created, expires time.Time
	failed           int
	used             bool
}

func newLiveLabPairing(now time.Time, install [16]byte, c *liveClientFixture) (*liveLabPairing, string, error) {
	return newLiveLabPairingUntil(now, install, c, 30*time.Second)
}
func newLiveLabPairingUntil(now time.Time, install [16]byte, c *liveClientFixture, lifetime time.Duration) (*liveLabPairing, string, error) {
	number, err := rand.Int(rand.Reader, big.NewInt(100_000_000))
	if err != nil {
		return nil, "", err
	}
	code := fmt.Sprintf("%08d", number.Int64())
	p := &liveLabPairing{leaf: append([]byte(nil), c.tls.Leaf.Raw...), proof: c.public(), created: now,
		expires: now.Add(lifetime), codeHash: sha256.Sum256([]byte(code))}
	if _, err = rand.Read(p.challenge[:]); err != nil {
		return nil, "", err
	}
	p.signature = ed25519.Sign(c.proof, liveEnrollmentBytes(install, p))
	return p, code, nil
}

func (p *liveLabPairing) pending(now time.Time) bool {
	return p != nil && !p.used && p.failed < 3 && !now.Before(p.created) && now.Before(p.expires)
}

func (p *liveLabPairing) approve(now time.Time, install [16]byte, code string) bool {
	if !p.pending(now) {
		return false
	}
	candidate := sha256.Sum256([]byte(code))
	if len(code) != 8 || subtle.ConstantTimeCompare(candidate[:], p.codeHash[:]) != 1 ||
		!ed25519.Verify(p.proof[:], liveEnrollmentBytes(install, p), p.signature) {
		p.failed++
		return false
	}
	p.used = true
	p.codeHash = [32]byte{}
	return true
}

func liveEnrollmentBytes(install [16]byte, p *liveLabPairing) []byte {
	leaf := sha256.Sum256(p.leaf)
	b := append([]byte(liveEnrollTag), install[:]...)
	b = append(b, "C"...)
	b = append(b, leaf[:]...)
	b = append(b, p.proof[:]...)
	b = append(b, p.challenge[:]...)
	b = append(b, p.codeHash[:]...)
	return strconv.AppendInt(b, p.expires.Unix(), 10)
}

type liveGatewayFixture struct {
	listener  *quic.Listener
	transport *quic.Transport
	socket    *net.UDPConn
	cancel    context.CancelFunc
	done      chan struct{}
}

func bindLiveGateway(ctx context.Context, g *liveLabGate, address string, server tls.Certificate, issuer [32]byte, origin netip.AddrPort) (*liveGatewayFixture, error) {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || origin.Addr() != addr.Addr() {
		return nil, errLiveLab
	}
	return bindLiveGatewayAt(ctx, g, addr, server, issuer, origin, nil)
}

// The isolated split-host test validates its private placement before binding.
func bindLiveGatewayAt(ctx context.Context, g *liveLabGate, addr netip.AddrPort, server tls.Certificate, issuer [32]byte, origin netip.AddrPort, trace func(*http.Request) (string, bool)) (*liveGatewayFixture, error) {
	if (g.renewal != nil || g.authorityV3Renewal != nil || g.commissioned != nil) && (!addr.Addr().IsLoopback() || !origin.Addr().IsLoopback()) {
		return nil, errLiveLab
	}
	base := &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true}
	cfg := base.Clone()
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		current := base.Clone()
		current.ClientCAs = g.pool()
		return current, nil
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: socket}
	refillStreams := g.authorityV3Renewal != nil && authorityV3RefillEnabled(g.authorityV3Renewal.Profile)
	wideStreams := refillStreams || (g.authorityV3Renewal != nil && authorityV3Stream64Enabled(g.authorityV3Renewal.Profile))
	incoming := int64(2)
	if g.renewal != nil || g.authorityV3Renewal != nil {
		incoming = renewalLabConcurrentStreams + 1
	}
	if wideStreams {
		incoming = authorityV3Stream64AdmissionWorkers + 1 // existing control stream plus one bounded rejection lane
	}
	listener, err := transport.Listen(cfg, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: incoming, MaxIncomingUniStreams: -1})
	if err != nil {
		return nil, errors.Join(err, transport.Close(), socket.Close())
	}
	serving, cancel := context.WithCancel(ctx)
	ready := &liveGatewayFixture{listener: listener, transport: transport, socket: socket, cancel: cancel, done: make(chan struct{})}
	scope := g.routeScope()
	go func() {
		defer close(ready.done)
		var wg sync.WaitGroup
		defer wg.Wait()
		connectionLimit := 4
		if g.capacity != 0 {
			connectionLimit = g.capacity * splitMultiActivePerDevice
		}
		semaphore := make(chan struct{}, connectionLimit)
		for {
			select {
			case semaphore <- struct{}{}:
			case <-serving.Done():
				return
			}
			conn, e := listener.Accept(serving)
			if e != nil {
				<-semaphore
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-semaphore }()
				defer conn.CloseWithError(0, "")
				peers := conn.ConnectionState().TLS.PeerCertificates
				if len(peers) != 1 {
					return
				}
				bound := peers[0]
				var b liveBinding
				var request context.Context
				var release func()
				var ok bool
				permit := g.permits
				var observed func(Envelope) bool
				if g.authorityV3Renewal != nil {
					b, request, release, permit, observed, ok = g.authorizeAuthorityV3(serving, bound.Raw, conn.ConnectionState().TLS)
				} else if g.renewal != nil {
					b, request, release, permit, observed, ok = g.renewal.authorizeRenewable(serving, bound.Raw, conn.ConnectionState().TLS)
				} else {
					b, request, release, ok = g.authorize(serving, bound.Raw)
				}
				if !ok {
					return
				}
				defer release()
				if g.renewal != nil || g.authorityV3Renewal != nil {
					// A client that cannot verify renewal closes its own connection.
					// Cancel its origin request immediately, not at the successor deadline.
					owned, cancel := context.WithCancel(request)
					stop := context.AfterFunc(conn.Context(), cancel)
					defer stop()
					defer cancel()
					request = owned
				}
				p := (ingressPolicy{issuer: issuer[:], proof: b.Proof[:], digest: b.Digest, scope: &scope}).routePin()
				p.dynamicTime = true
				p.liveClock = func() uint64 { return uint64(time.Now().Unix()) }
				if g.authorityV3Renewal != nil {
					_ = serveRenewableLabApplicationProfile(request, conn, p, routeHandshakeScope{scope.sourceOperator, scope.sourceEdge, scope.destinationOperator}, bound, origin, permit, trace, observed, wideStreams, refillStreams, g.authorityV3Renewal.refillDrop, g.authorityV3FreshUse)
					return
				}
				if g.renewal != nil {
					_ = serveRenewableLabApplication(request, conn, p, routeHandshakeScope{scope.sourceOperator, scope.sourceEdge, scope.destinationOperator}, bound, origin, permit, trace, observed)
					return
				}
				result := servePinnedLocalApplicationWithBoundary(request, conn, p, routeHandshakeScope{scope.sourceOperator, scope.sourceEdge, scope.destinationOperator}, bound, origin, permit, trace, observed)
				if g.capacity != 0 && request.Err() != nil {
					// Revocation resets the application stream first. Closing the
					// connection immediately can mask RESET_STREAM with an ambiguous
					// application connection close. Give the peer bounded time to
					// observe the reset; this never restores authorization.
					select {
					case <-conn.Context().Done():
					case <-serving.Done():
					case <-time.After(2 * time.Second):
					}
				} else if result == nil && g.capacity != 0 {
					// A successful reply can be buffered by QUIC until a human reads it.
					// Keep only this completed peer until it closes or its original
					// authorization ends. The existing connection quota and QUIC
					// idle timeout bound resources; no new stream is admitted here.
					select {
					case <-request.Done():
					case <-conn.Context().Done():
					}
				} else if result == nil {
					select {
					case <-request.Done():
					case <-conn.Context().Done():
					case <-time.After(2 * time.Second):
					}
				}
			}()
		}
	}()
	return ready, nil
}
func (g *liveGatewayFixture) close() error {
	g.cancel()
	e := errors.Join(g.listener.Close(), g.transport.Close(), g.socket.Close())
	<-g.done
	return e
}
func (c *liveClientFixture) denied(parent context.Context, address string) bool {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if c.client != nil {
		b, e := c.client.Open(ctx)
		if b != nil {
			_ = b.Close()
		}
		return e != nil && ctx.Err() == nil
	}
	r := c.ready
	r.Endpoint = address
	scope := (ingressPolicy{}).routeScope()
	h := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge,
		DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, ProofPublicKey: c.public(), NowUnix: uint64(time.Now().Unix())}
	if _, e := rand.Read(h.ClientNonce[:]); e != nil {
		return false
	}
	conn, e := DialTransportSession(ctx, r, h)
	if conn != nil {
		_ = conn.Close()
	}
	return e != nil && ctx.Err() == nil
}
func openLivePrefix(parent context.Context, c *liveClientFixture, want []byte) (io.ReadCloser, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	body, e := c.client.Open(ctx)
	if e != nil {
		return nil, e
	}
	prefix := make([]byte, len(want))
	if _, e = io.ReadFull(body, prefix); e != nil || !bytes.Equal(prefix, want) {
		_ = body.Close()
		return nil, errLiveLab
	}
	return body, nil
}

type liveLabOrigin struct {
	fetch    func(context.Context) ([]byte, error)
	expected [32]byte
	prefix   []byte
}

func runLiveEnrollmentLab(t *testing.T, in io.Reader, out io.Writer) error {
	return runLiveEnrollmentLabWithOrigin(t, in, out, nil)
}

func runLiveEnrollmentLabWithOrigin(t *testing.T, in io.Reader, out io.Writer, upstream *liveLabOrigin) (result error) {
	if upstream == nil {
		upstream = &liveLabOrigin{fetch: func(context.Context) ([]byte, error) { return []byte("PQ"), nil },
			expected: sha256.Sum256([]byte("PQ")), prefix: []byte("P")}
	}
	if len(upstream.prefix) == 0 {
		upstream.prefix = []byte("P")
	}
	if upstream.fetch == nil || len(upstream.prefix) > 32 {
		return errLiveLab
	}
	ctx, cancel := context.WithTimeout(t.Context(), 48*time.Second)
	defer cancel()
	dir := t.TempDir()
	floor := filepath.Join(dir, "retained")
	if err := os.Mkdir(floor, 0700); err != nil {
		return err
	}
	gwKey, e := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if e != nil {
		return e
	}
	b, e := makeLiveClient(dir, "b", gwKey)
	if e != nil {
		return e
	}
	c, e := makeLiveClient(dir, "c", gwKey)
	if e != nil {
		return e
	}
	issuer, signer, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	op, opKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	install := randomFixtureID()
	gate := &liveLabGate{installation: install, operator: op, floor: floor, active: make(map[[32]byte]map[*context.CancelFunc]bool)}
	var traffic atomic.Int32
	release := make(chan struct{})
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		traffic.Add(1)
		body, err := upstream.fetch(r.Context())
		if err != nil || len(body) > 1024 || len(body) <= len(upstream.prefix) || !bytes.HasPrefix(body, upstream.prefix) ||
			sha256.Sum256(body) != upstream.expected {
			http.Error(w, "unexpected isolated lab origin response", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(upstream.prefix)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
			_, _ = w.Write(body[len(upstream.prefix):])
		case <-ctx.Done():
		}
	}))
	defer app.Close()
	origin := netip.MustParseAddrPort(app.Listener.Addr().String())
	gateway, e := bindLiveGateway(ctx, gate, "127.0.0.1:0", gwKey, [32]byte(issuer), origin)
	if e != nil {
		return e
	}
	address := gateway.listener.Addr().String()
	defer func() {
		if gateway != nil {
			result = errors.Join(result, gateway.close())
		}
		s, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address)))
		if err == nil {
			err = s.Close()
		}
		result = errors.Join(result, err)
		app.Close()
		if connection, e := net.DialTimeout("tcp4", origin.String(), 300*time.Millisecond); e == nil {
			_ = connection.Close()
			result = errors.Join(result, errLiveLab)
		}
		if result == nil {
			_, result = fmt.Fprintln(out, "cleanup=true; ready=false; pilot_authorized=false")
		}
	}()
	bPin, e := b.makeGrant(address, signer)
	if e != nil {
		return e
	}
	snapshot := liveSnapshot{Installation: install, Service: serviceName, Revision: 1, Expires: time.Now().Add(50 * time.Second).Unix(), Routes: []liveBinding{bPin}}
	sign := func(s liveSnapshot) []byte {
		raw, _ := json.Marshal(s)
		return ed25519.Sign(opKey, append([]byte(liveLabTag), raw...))
	}
	if e = gate.apply(snapshot, sign(snapshot)); e != nil {
		return e
	}
	bBody, e := openLivePrefix(ctx, b, upstream.prefix)
	if e != nil {
		return fmt.Errorf("B baseline: %w", e)
	}
	defer bBody.Close()
	var cBody io.ReadCloser
	defer func() {
		if cBody != nil {
			_ = cBody.Close()
		}
	}()
	state := "absent"
	var granted liveSnapshot
	var pairing *liveLabPairing
	fmt.Fprintln(out, "Isolated live enrollment lab. status | probe C | pair C | pending | approve C CODE | grant C service.example | revoke C | restart | exit (48s limit)")
	newDenied := func() bool { before := traffic.Load(); return c.denied(ctx, address) && traffic.Load() == before }
	type line struct {
		text string
		err  error
	}
	input := make(chan line)
	go func() {
		defer close(input)
		scan := bufio.NewScanner(in)
		for scan.Scan() {
			select {
			case input <- line{text: scan.Text()}:
			case <-ctx.Done():
				return
			}
		}
		if scan.Err() != nil {
			select {
			case input <- line{err: scan.Err()}:
			case <-ctx.Done():
			}
		}
	}()
	for {
		var current line
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-input:
			if !ok {
				return nil
			}
			current = item
		}
		if current.err != nil {
			return current.err
		}
		cmd := strings.Fields(current.text)
		switch {
		case strings.Join(cmd, " ") == "status":
			fmt.Fprintf(out, "C=%s; revision=%d\n", state, snapshot.Revision)
		case strings.Join(cmd, " ") == "probe C" && state != "granted":
			if !newDenied() {
				return fmt.Errorf("deny proof: %w", errLiveLab)
			}
			fmt.Fprintln(out, "C denied before origin")
		case strings.Join(cmd, " ") == "pair C" && state == "absent":
			var code string
			pairing, code, e = newLiveLabPairing(time.Now(), install, c)
			if e != nil {
				return e
			}
			state = "pending"
			fmt.Fprintf(out, "SIMULATED CLIENT C: PAIR_CODE=%s (30s; compare out of band in a real pilot)\n", code)
		case strings.Join(cmd, " ") == "pending":
			if !pairing.pending(time.Now()) {
				fmt.Fprintln(out, "No pending pairing")
				continue
			}
			fmt.Fprintf(out, "Test User | device C | pending | fingerprint=%x\n", sha256.Sum256(pairing.leaf))
		case len(cmd) == 3 && cmd[0] == "approve" && cmd[1] == "C":
			if !pairing.pending(time.Now()) {
				fmt.Fprintln(out, "No pending pairing")
				continue
			}
			if !pairing.approve(time.Now(), install, cmd[2]) {
				fmt.Fprintln(out, "Pairing rejected")
				continue
			}
			state = "enrolled"
			fmt.Fprintln(out, "C enrolled; no access")
		case len(cmd) == 3 && cmd[0] == "grant" && cmd[1] == "C":
			if cmd[2] != serviceName {
				fmt.Fprintln(out, "service not enabled in this lab")
				continue
			}
			if state != "enrolled" {
				fmt.Fprintln(out, "C must enroll first and not be revoked")
				continue
			}
			if pairing == nil || !pairing.used || pairing.proof != c.public() || !bytes.Equal(pairing.leaf, c.tls.Leaf.Raw) {
				return errLiveLab
			}
			pin, err := c.makeGrant(address, signer)
			if err != nil {
				return err
			}
			snapshot.Revision++
			snapshot.Routes = []liveBinding{bPin, pin}
			if err = gate.apply(snapshot, sign(snapshot)); err != nil {
				return err
			}
			granted = snapshot
			cBody, err = openLivePrefix(ctx, c, upstream.prefix)
			if err != nil {
				return fmt.Errorf("C admitted request: %w", err)
			}
			state = "granted"
			fmt.Fprintln(out, "C grant active; gateway unchanged")
		case strings.Join(cmd, " ") == "revoke C" && state == "granted":
			snapshot.Revision++
			snapshot.Routes = []liveBinding{bPin}
			if e = gate.apply(snapshot, sign(snapshot)); e != nil {
				return e
			}
			var tail [1]byte
			n, err := cBody.Read(tail[:])
			if n != 0 || err == nil || !newDenied() {
				return errLiveLab
			}
			close(release)
			rest, err := io.ReadAll(io.LimitReader(bBody, 1025))
			all := append(append([]byte(nil), upstream.prefix...), rest...)
			if err != nil || sha256.Sum256(all) != upstream.expected {
				return errLiveLab
			}
			state = "revoked"
			fmt.Fprintln(out, "C active stream reset; C new request denied; B same stream complete")
		case strings.Join(cmd, " ") == "restart" && state == "revoked":
			if gate.apply(granted, sign(granted)) == nil {
				return errLiveLab
			}
			if e = gateway.close(); e != nil {
				return e
			}
			gateway = nil
			revision, checksum, err := readLiveLabFloor(floor)
			if err != nil || revision != snapshot.Revision {
				return errLiveLab
			}
			newGate := &liveLabGate{installation: install, operator: op, floor: floor, revision: revision, checksum: checksum, active: make(map[[32]byte]map[*context.CancelFunc]bool)}
			if newGate.apply(granted, sign(granted)) == nil {
				return errLiveLab
			}
			if e = newGate.apply(snapshot, sign(snapshot)); e != nil {
				return e
			}
			gate = newGate
			gateway, e = bindLiveGateway(ctx, gate, address, gwKey, [32]byte(issuer), origin)
			if e != nil {
				return e
			}
			if !newDenied() {
				return errLiveLab
			}
			body, err := b.client.Fetch(ctx)
			if err != nil || sha256.Sum256([]byte(body)) != upstream.expected {
				return errLiveLab
			}
			fmt.Fprintln(out, "C remains revoked; stale revision rejected")
		case strings.Join(cmd, " ") == "exit":
			return nil
		case len(cmd) == 0:
		default:
			fmt.Fprintln(out, "Command not available in the current lab state.")
		}
	}
}
