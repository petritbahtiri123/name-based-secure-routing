//go:build roadmap_fixture

package authority

// This single-record adapter is deliberately compiled only in the roadmap
// fixture. It exposes no listener and is not a deployment authorization store.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const desktopLabApprovalSeconds = 120

type desktopBootstrapLab struct {
	mu                sync.Mutex
	operator, profile string
	now               func() uint64
	delegate          InitialEnrollmentService
	ca                *x509.Certificate
	caKey             ed25519.PrivateKey

	pending, approved, issued, consumed, withdrawn              bool
	attempts                                                    int
	expires, certExpires, lastNow                               uint64
	device                                                      EnrollmentDeviceSigningKey
	csrDigest, fingerprint, codeHash, requestDigest, peerDigest [32]byte
	subject                                                     string
}

func newDesktopBootstrapLab(operator, profile string, now func() uint64, delegate InitialEnrollmentService) (*desktopBootstrapLab, error) {
	if !validTextID(operator) || !validTextID(profile) || now == nil || isNilDependency(delegate) {
		return nil, ErrInvalidAuthority
	}
	n := now()
	if n == 0 || !validUnixTime(n) || !validUnixTime(n+600) || n+600 < n {
		return nil, ErrInvalidAuthority
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := desktopLabSerial()
	if err != nil {
		return nil, err
	}
	caTemplate := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "NBSR isolated bootstrap fixture"},
		NotBefore: time.Unix(int64(n)-1, 0), NotAfter: time.Unix(int64(n+600), 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, public, key)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &desktopBootstrapLab{operator: operator, profile: profile, now: now, delegate: delegate, ca: ca, caKey: key, lastNow: n}, nil
}

func desktopLabSerial() (*big.Int, error) {
	v, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	return v.Add(v, big.NewInt(1)), nil
}

func (g *desktopBootstrapLab) clientCAPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(g.ca)
	return pool
}

func (g *desktopBootstrapLab) verifiedRequest(wire []byte, n uint64) (VerifiedEnrollmentRequest, error) {
	if len(wire) == 0 || len(wire) > maxEnrollmentRequestBodySize || n == 0 || !validUnixTime(n) {
		return VerifiedEnrollmentRequest{}, ErrBootstrapUnauthorized
	}
	verified, status, err := authenticateEnrollmentForServer(wire, g.operator, g.profile, n)
	if err != nil || status != "" {
		return VerifiedEnrollmentRequest{}, ErrBootstrapUnauthorized
	}
	return verified, nil
}

func desktopLabParseCSR(raw []byte, device EnrollmentDeviceSigningKey) (*x509.CertificateRequest, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, ErrBootstrapUnauthorized
	}
	csr, err := x509.ParseCertificateRequest(raw)
	if err != nil || csr.CheckSignature() != nil {
		return nil, ErrBootstrapUnauthorized
	}
	key, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize || bytes.Equal(key, device.PublicKey[:]) {
		return nil, ErrBootstrapUnauthorized
	}
	return csr, nil
}

// submit verifies possession of both separate keys. IT must match fingerprint
// from the original client on an independently authenticated channel; the
// short code is only a correlation value and never sufficient by itself.
func (g *desktopBootstrapLab) submit(wire, csrRaw []byte) (string, [32]byte, error) {
	var zero [32]byte
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending || g.withdrawn {
		return "", zero, ErrBootstrapUnauthorized
	}
	n, clockOK := g.readNowLocked()
	if !clockOK || n+desktopLabApprovalSeconds < n || !validUnixTime(n+desktopLabApprovalSeconds) {
		return "", zero, ErrBootstrapUnauthorized
	}
	verified, err := g.verifiedRequest(wire, n)
	if err != nil {
		return "", zero, err
	}
	device := verified.Payload().DeviceSigningKey
	if _, err = desktopLabParseCSR(csrRaw, device); err != nil {
		return "", zero, err
	}
	csrDigest := sha256.Sum256(csrRaw)
	binding := verified.Digest()
	var material [64]byte
	copy(material[:32], binding[:])
	copy(material[32:], csrDigest[:])
	fp := sha256.Sum256(material[:])
	value, err := rand.Int(rand.Reader, big.NewInt(100000000))
	if err != nil {
		return "", zero, err
	}
	code := fmt.Sprintf("%08d", value.Int64())
	g.pending, g.expires, g.device, g.csrDigest, g.fingerprint, g.codeHash = true, n+desktopLabApprovalSeconds, device, csrDigest, fp, sha256.Sum256([]byte(code))
	return code, fp, nil
}

func (g *desktopBootstrapLab) approve(code string, fingerprint [32]byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	n, clockOK := g.readNowLocked()
	if !clockOK || !g.pending || g.approved || g.withdrawn || n >= g.expires {
		return ErrBootstrapUnauthorized
	}
	codeHash := sha256.Sum256([]byte(code))
	if len(code) != 8 || subtle.ConstantTimeCompare(codeHash[:], g.codeHash[:]) != 1 || subtle.ConstantTimeCompare(fingerprint[:], g.fingerprint[:]) != 1 {
		g.attempts++
		if g.attempts >= 3 {
			g.withdrawn = true
		}
		return ErrBootstrapUnauthorized
	}
	g.approved = true
	g.codeHash = [32]byte{}
	return nil
}

// issue accepts a fresh request only for the already approved device and
// unchanged CSR. The certificate expires no later than ACP's signed deadline.
func (g *desktopBootstrapLab) issue(wire, csrRaw []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.issueLocked(wire, csrRaw)
}

func (g *desktopBootstrapLab) issueLocked(wire, csrRaw []byte) ([]byte, error) {
	n, clockOK := g.readNowLocked()
	if !clockOK || !g.approved || g.issued || g.withdrawn || n >= g.expires {
		return nil, ErrBootstrapUnauthorized
	}
	verified, err := g.verifiedRequest(wire, n)
	if err != nil {
		return nil, err
	}
	req := verified.Payload()
	if req.DeviceSigningKey != g.device || sha256.Sum256(csrRaw) != g.csrDigest {
		return nil, ErrBootstrapUnauthorized
	}
	csr, err := desktopLabParseCSR(csrRaw, g.device)
	if err != nil {
		return nil, err
	}
	expiry := req.DeadlineUnix
	if g.expires < expiry {
		expiry = g.expires
	}
	if expiry <= n {
		return nil, ErrBootstrapUnauthorized
	}
	serial, err := desktopLabSerial()
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "NBSR approved lab enrollment"},
		NotBefore: time.Unix(int64(n)-1, 0), NotAfter: time.Unix(int64(expiry), 0),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, g.ca, csr.PublicKey, g.caKey)
	if err != nil {
		return nil, err
	}
	g.peerDigest = sha256.Sum256(der)
	g.subject = "desktop-lab-" + hex.EncodeToString(g.peerDigest[:16])
	g.requestDigest = verified.Digest()
	g.certExpires = expiry
	g.issued = true
	// This one-record issuer never issues another certificate.
	clear(g.caKey)
	g.caKey = nil
	return der, nil
}

func (g *desktopBootstrapLab) AuthorizeInitialEnrollment(ctx context.Context, req *http.Request) (BootstrapAuthorization, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n, clockOK := g.readNowLocked()
	if !clockOK || ctx == nil || ctx.Err() != nil || req == nil || req.URL == nil || req.URL.Path != "/acp/enroll" ||
		!g.issued || g.withdrawn || n >= g.certExpires || req.Method != http.MethodPost ||
		req.TLS == nil || req.TLS.Version != tls.VersionTLS13 || req.TLS.NegotiatedProtocol != "h2" || len(req.TLS.PeerCertificates) == 0 ||
		req.TLS.PeerCertificates[0] == nil || sha256.Sum256(req.TLS.PeerCertificates[0].Raw) != g.peerDigest {
		return BootstrapAuthorization{}, ErrBootstrapUnauthorized
	}
	for _, chain := range req.TLS.VerifiedChains {
		if len(chain) >= 2 && chain[0] != nil && chain[len(chain)-1] != nil && sha256.Sum256(chain[0].Raw) == g.peerDigest && bytes.Equal(chain[len(chain)-1].Raw, g.ca.Raw) {
			return BootstrapAuthorization{Subject: g.subject}, nil
		}
	}
	return BootstrapAuthorization{}, ErrBootstrapUnauthorized
}

func (g *desktopBootstrapLab) DecideInitialEnrollment(ctx context.Context, auth BootstrapAuthorization, req VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
	g.mu.Lock()
	payload := req.Payload()
	n, clockOK := g.readNowLocked()
	if !clockOK || ctx == nil || ctx.Err() != nil || !g.issued || g.withdrawn || g.consumed || n >= g.certExpires ||
		auth.Subject != g.subject || req.Digest() != g.requestDigest || payload.DeviceSigningKey != g.device ||
		payload.SourceOperator != g.operator || payload.Profile != g.profile {
		g.mu.Unlock()
		return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
	}
	// Mark terminal before delegation. A failure or ambiguous result cannot
	// be retried as a different enrollment; the runtime handles exact replay.
	g.consumed = true
	g.mu.Unlock()
	return g.delegate.DecideInitialEnrollment(ctx, auth, req)
}

// A backward or invalid clock is terminal for this single-use lab record.
func (g *desktopBootstrapLab) readNowLocked() (uint64, bool) {
	n := g.now()
	if n == 0 || !validUnixTime(n) || n < g.lastNow {
		g.withdrawn = true
		clear(g.caKey)
		g.caKey = nil
		return 0, false
	}
	g.lastNow = n
	return n, true
}

func (g *desktopBootstrapLab) withdraw() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.withdrawn = true
	clear(g.caKey)
	g.caKey = nil
}

var _ BootstrapAuthorizer = (*desktopBootstrapLab)(nil)
var _ InitialEnrollmentService = (*desktopBootstrapLab)(nil)

// newDesktopLabHTTPRuntime uses the existing runtime factory unchanged for
// ordinary signed ACP. Only its initialization-only client gets the ephemeral
// mTLS certificate; it is not written to DPAPI or reused for freshness.
func newDesktopLabHTTPRuntime(cfg HTTPRuntimeConfig, certificate tls.Certificate) (*ClientRuntime, error) {
	p := cfg.Provider
	if p.TLSConfig == nil || p.TLSConfig.GetClientCertificate != nil || len(p.TLSConfig.Certificates) != 0 ||
		len(certificate.Certificate) != 1 || certificate.PrivateKey == nil {
		return nil, ErrInvalidAuthority
	}
	runtime, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		return nil, err
	}
	enrollmentTLS := p.TLSConfig.Clone()
	enrollmentTLS.Certificates = []tls.Certificate{certificate}
	enrollment, err := NewEnrollmentHTTPClient(EnrollmentHTTPClientConfig{
		Endpoint: p.Endpoint, TLSConfig: enrollmentTLS, SourceOperator: p.SourceOperator, Profile: p.Profile,
		Signer: p.Signer, ResultIssuers: cfg.EnrollmentIssuers, Options: p.Options, NowUnix: p.NowUnix,
	})
	if err != nil {
		_ = runtime.Close()
		return nil, err
	}
	if err = runtime.enrollment.Close(); err != nil {
		_ = enrollment.Close()
		_ = runtime.Close()
		return nil, err
	}
	runtime.enrollment = enrollment
	return runtime, nil
}
