//go:build roadmap_fixture

package fixture

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Server-owned registration state: the client supplies only the signed
// enrollment public key. The assigned device ID is generated on this side.
type desktopRegistry struct {
	mu     sync.RWMutex
	record authority.DeviceACPRequestKey
	now    func() uint64
}

func (r *desktopRegistry) DecideInitialEnrollment(ctx context.Context, _ authority.BootstrapAuthorization, req authority.VerifiedEnrollmentRequest) (authority.EnrollmentDecision, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		return authority.EnrollmentDecision{}, ctx.Err()
	}
	p := req.Payload()
	key := p.DeviceSigningKey
	if r.record.DeviceID != ([32]byte{}) || key.Purpose != identity.PurposeDeviceACPRequest || key.Generation == 0 || key.Thumbprint != sha256.Sum256(key.PublicKey[:]) {
		return authority.EnrollmentDecision{Status: authority.EnrollmentStatusRejected}, nil
	}
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		return authority.EnrollmentDecision{}, err
	}
	now := r.now()
	device := identity.DeviceIdentity{ID: id, SourceOperatorID: p.SourceOperator, CredentialGeneration: key.Generation, CredentialNotBefore: now - 1, CredentialExpiresAt: now + 600, SigningKey: identity.KeyRef{ID: key.KeyID, Purpose: key.Purpose, Generation: key.Generation, Thumbprint: key.Thumbprint}}
	r.record = authority.DeviceACPRequestKey{KID: key.KeyID, PublicKey: key.PublicKey, Purpose: key.Purpose, KeyGeneration: key.Generation, DeviceID: id, CredentialGeneration: key.Generation, CredentialNotBefore: device.CredentialNotBefore, CredentialExpiresAt: device.CredentialExpiresAt, SourceOperator: p.SourceOperator, Thumbprint: key.Thumbprint, NotBefore: now - 1, ExpiresAt: now + 600}
	return authority.EnrollmentDecision{Status: authority.EnrollmentStatusAccepted, DeviceIdentity: &device}, nil
}
func (r *desktopRegistry) ResolveDeviceACPRequestKey(ctx context.Context, kid []byte, now uint64) (authority.DeviceACPRequestKey, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if ctx.Err() != nil {
		return authority.DeviceACPRequestKey{}, ctx.Err()
	}
	if r.record.DeviceID == ([32]byte{}) || !bytes.Equal(kid, r.record.KID[:]) || now < r.record.NotBefore || now >= r.record.ExpiresAt {
		return authority.DeviceACPRequestKey{}, authority.ErrUnknownIdentity
	}
	return r.record, nil
}

type desktopRouteIssuer struct {
	private    ed25519.PrivateKey
	kid        []byte
	now        func() uint64
	generation authority.AuthorityGeneration
}

func (s *desktopRouteIssuer) CurrentAuthorityGeneration(context.Context, string, string) (authority.AuthorityGeneration, error) {
	return s.generation, nil
}
func (s *desktopRouteIssuer) DecideAuthority(ctx context.Context, req authority.VerifiedACPRequest) (authority.ACPDecision, error) {
	if err := ctx.Err(); err != nil {
		return authority.ACPDecision{}, err
	}
	dec := authority.ACPDecision{Status: authority.ACPResultStatusSuccess, AuthorityGeneration: s.generation}
	if req.Operation() == authority.ACPOperationFreshness {
		dec.Artifact = []byte("demo-freshness-v1")
		return dec, nil
	}
	route, ok := req.Acquire()
	if !ok {
		return authority.ACPDecision{Status: authority.ACPResultStatusPolicyDenied, AuthorityGeneration: s.generation}, nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return authority.ACPDecision{}, err
	}
	wire, err := authority.SignDemoRouteGrant(ctx, authority.DemoRouteGrantInput{Key: route.Key, Intent: route.Intent, NotBefore: s.now(), Nonce: nonce, KID: s.kid}, s.private)
	if err != nil {
		return authority.ACPDecision{}, err
	}
	dec.Artifact = wire
	return dec, nil
}

// DesktopLabServer owns a real SourceOperatorRuntime over loopback. A new
// device is unknown until the authenticated operator approves the request and
// the client completes mTLS enrollment. No pre-enrolled client secret exists.
type DesktopLabServer struct {
	Operator          *authority.DesktopLabOperator
	Endpoint          string
	TLS               *tls.Config
	ClientRoots       *x509.CertPool
	Issuers           *authority.StaticIssuerResolver
	Checkpoint        authority.CheckpointClaims
	Route             authority.AcquireRequest
	RouteIssuerKID    []byte
	RouteIssuerPublic [32]byte
	runtime           *authority.SourceOperatorRuntime
	server            *http.Server
	closeOnce         sync.Once
	releaseMaterial   func()
	Commissioning     *DesktopLabCommissioning
}

func DesktopLabNow() uint64 { return uint64(time.Now().Unix()) }

// NewOwnedDesktopTempDir creates a fresh lab-owned directory under the actual
// OS temp parent. Never use this to repair an existing caller-supplied profile.
func NewOwnedDesktopTempDir(prefix string) (string, error) {
	parent, err := filepath.Abs(os.TempDir())
	if err != nil {
		return "", err
	}
	parent, err = filepath.EvalSymlinks(parent)
	if err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, prefix)
}

type DesktopLabCommissioning struct {
	Route       authority.AcquireRequest
	Pins        [5][32]byte
	Certificate []byte
	Endpoint    string
}
type desktopSourceMaterial struct {
	anchor, route, acp, enrollment, tlsKey ed25519.PrivateKey
	certificate                            tls.Certificate
	roots                                  *x509.CertPool
	commissioning                          *DesktopLabCommissioning
}

func (m *desktopSourceMaterial) clear() {
	clear(m.anchor)
	clear(m.route)
	clear(m.acp)
	clear(m.enrollment)
	clear(m.tlsKey)
}
func StartDesktopLab(runtimeDir string, proofThumbprint authority.ProofKeyThumbprint) (*DesktopLabServer, error) {
	return startDesktopLab(runtimeDir, proofThumbprint, nil, false)
}
func StartProtectedDesktopLab(runtimeDir string, proofThumbprint authority.ProofKeyThumbprint) (*DesktopLabServer, error) {
	return startDesktopLab(runtimeDir, proofThumbprint, nil, true)
}
func startDesktopLab(runtimeDir string, proofThumbprint authority.ProofKeyThumbprint, restore *DesktopLabCommissioning, protected bool) (*DesktopLabServer, error) {
	if proofThumbprint == (authority.ProofKeyThumbprint{}) {
		return nil, authority.ErrBindingMismatch
	}
	if restore == nil {
		if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
			return nil, err
		}
	}
	idemPath := filepath.Join(runtimeDir, "desktop-acp-idempotency.cbor")
	if restore != nil {
		idemPath = filepath.Join(runtimeDir, "desktop-source", "desktop-acp-idempotency.cbor")
		info, err := os.Lstat(idemPath)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, authority.ErrStoragePathRejected
		}
	}
	now := DesktopLabNow()
	route, err := demoRouteTemplate(now)
	if err != nil {
		return nil, err
	}
	route.Key.ProofThumbprint = proofThumbprint
	if restore != nil {
		if restore.Route.Key.ProofThumbprint != proofThumbprint || restore.Route.Intent.ExpiresAt <= now || restore.Route.Device != (identity.DeviceIdentity{}) {
			return nil, authority.ErrBindingMismatch
		}
		route = restore.Route
	}
	material, err := prepareDesktopSourceMaterial(runtimeDir, route, restore, protected)
	if err != nil {
		return nil, err
	}
	if material.commissioning != nil {
		idemPath = filepath.Join(runtimeDir, "desktop-source", "desktop-acp-idempotency.cbor")
	}
	registry := &desktopRegistry{now: DesktopLabNow}
	routePub, acpPub, enrollPub := material.route.Public().(ed25519.PublicKey), material.acp.Public().(ed25519.PublicKey), material.enrollment.Public().(ed25519.PublicKey)
	routeKID, acpKID, enrollKID := []byte("desktop-lab-route"), []byte("desktop-lab-acp"), []byte("desktop-lab-enroll")
	policy := &desktopRouteIssuer{private: material.route, kid: routeKID, now: DesktopLabNow, generation: route.Key.AuthorityGeneration}
	// Own the lifetime idempotency lock before opening the source policy:
	// a competing reopen must never mutate a running installation.
	// Freshness reserves up to 1 MiB per retained response even when the
	// fixture evidence is small. Bound this private one-device lab to 32
	// records/16 MiB so several explicit checks plus provisioning fit.
	store, err := authority.NewFileIdempotencyStore(authority.FileIdempotencyStoreConfig{Path: idemPath, DeploymentMode: authority.IdempotencyDeploymentSingleNode, ReplicaCount: 1, MaxEntries: 32, MaxBytes: 16 << 20, CleanupGraceSeconds: 1, NowUnix: DesktopLabNow})
	if err != nil {
		material.clear()
		return nil, err
	}
	operator, err := prepareDesktopSourceOperator(runtimeDir, route, registry, policy, material, restore != nil)
	if err != nil {
		_ = store.Close()
		material.clear()
		return nil, err
	}
	var complete bool
	defer func() {
		if !complete {
			operator.Close()
			_ = store.Close()
			material.clear()
		}
	}()
	generation := uint64(route.Key.AuthorityGeneration)
	record := func(kid []byte, public ed25519.PublicKey, purpose uint16) authority.IssuerRecord {
		return authority.IssuerRecord{KID: kid, PublicKey: [32]byte(public), Purpose: purpose, SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, Generation: generation, NotBefore: now - 1, ExpiresAt: now + 600}
	}
	acpPurpose, err := authority.ACPResultSigningPurpose()
	if err != nil {
		return nil, err
	}
	enrollPurpose, err := authority.EnrollmentResultSigningPurpose()
	if err != nil {
		return nil, err
	}
	issuers, err := authority.NewStaticIssuerResolver([]authority.IssuerRecord{record(routeKID, routePub, 1), record(acpKID, acpPub, acpPurpose), record(enrollKID, enrollPub, enrollPurpose)})
	if err != nil {
		return nil, err
	}
	runtime, err := operator.NewRuntime(authority.SourceOperatorRuntimeConfig{SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, ReplicaCount: 1, RequestKeys: registry, ACPResultSigner: &operatorSigner{kid: acpKID, purpose: acpPurpose, private: material.acp}, EnrollmentResultSigner: &operatorSigner{kid: enrollKID, purpose: enrollPurpose, private: material.enrollment}, Idempotency: store})
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	defer func() {
		if !complete {
			_ = runtime.Close()
		}
	}()
	serverTLS, err := operator.ConfigureDesktopLabTLS(&tls.Config{Certificates: []tls.Certificate{material.certificate}})
	if err != nil {
		return nil, err
	}
	addr := "127.0.0.1:0"
	if restore != nil {
		addr = restore.Endpoint
	}
	listener, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !complete {
			_ = listener.Close()
		}
	}()
	httpServer, err := authority.NewSourceOperatorHTTPServer(listener.Addr().String(), runtime, serverTLS)
	if err != nil {
		return nil, err
	}
	httpServer.Handler = operator.Handler(runtime)
	httpServer.ErrorLog = log.New(io.Discard, "", 0)
	checkpoint := authority.CheckpointClaims{SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, Generation: route.Key.AuthorityGeneration, IssuedAt: now - 1, FreshUntil: now + 300, Digest: authority.CheckpointDigest{7}}
	s := &DesktopLabServer{Operator: operator, Endpoint: "https://" + listener.Addr().String(), TLS: &tls.Config{RootCAs: material.roots, ServerName: "nbsr-demo-acp", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}, ClientRoots: operator.ClientCAPool(), Issuers: issuers, Checkpoint: checkpoint, Route: route, RouteIssuerKID: routeKID, RouteIssuerPublic: [32]byte(routePub), runtime: runtime, server: httpServer, releaseMaterial: material.clear, Commissioning: material.commissioning}
	if s.Commissioning != nil {
		s.Commissioning.Endpoint = listener.Addr().String()
	}
	complete = true
	go func() { _ = httpServer.ServeTLS(listener, "", "") }()
	return s, nil
}
func (s *DesktopLabServer) Close() {
	if s != nil {
		s.closeOnce.Do(func() {
			s.Operator.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			drained := s.server.Shutdown(ctx) == nil
			cancel()
			_ = s.server.Close()
			_ = s.runtime.Close()
			// Never clear signing bytes still in use by a handler after a forced shutdown.
			if drained && s.releaseMaterial != nil {
				s.releaseMaterial()
			}
		})
	}
}
