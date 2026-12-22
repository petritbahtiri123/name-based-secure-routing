//go:build roadmap_fixture

package authority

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
	"errors"
	"regexp"
	"sync"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// The pre-ACP exchange is separate from the frozen ACP wire. A future
// deployment transport must authenticate the server and distinguish a known
// denial from an ambiguous response. This interface is lab-only.
type desktopLabExchange interface {
	Submit(context.Context, []byte, []byte) (string, [32]byte, error)
	Issue(context.Context, []byte, []byte, []byte) ([]byte, error)
}

type desktopLabPending struct {
	Code        string
	Fingerprint [32]byte
	ExpiresUnix uint64
}

type desktopEnrollmentController struct {
	mu                sync.Mutex
	cfg               HTTPRuntimeConfig
	roots             *x509.CertPool
	exchange          desktopLabExchange
	key               ed25519.PrivateKey
	csr               []byte
	signingKey        EnrollmentDeviceSigningKey
	fingerprint       [32]byte
	lastNow, expires  uint64
	pending, terminal bool
}

func newDesktopEnrollmentController(cfg HTTPRuntimeConfig, roots *x509.CertPool, exchange desktopLabExchange) (*desktopEnrollmentController, error) {
	if roots == nil || isNilDependency(exchange) || isNilDependency(cfg.Provider.Signer) || isNilDependency(cfg.EnrollmentStore) ||
		cfg.Provider.NowUnix == nil || cfg.Provider.TLSConfig == nil || cfg.Provider.TLSConfig.RootCAs == nil ||
		cfg.Provider.TLSConfig.InsecureSkipVerify || !validTextID(cfg.Provider.SourceOperator) || !validTextID(cfg.Provider.Profile) {
		return nil, ErrInvalidAuthority
	}
	if _, ok := cfg.EnrollmentStore.(InitialEnrollmentStateStore); !ok {
		return nil, ErrInvalidAuthority
	}
	n := cfg.Provider.NowUnix()
	if n == 0 || !validUnixTime(n) || n+desktopLabApprovalSeconds < n || !validUnixTime(n+desktopLabApprovalSeconds) {
		return nil, ErrInvalidAuthority
	}
	return &desktopEnrollmentController{cfg: cfg, roots: roots.Clone(), exchange: exchange, lastNow: n}, nil
}

func (c *desktopEnrollmentController) clockLocked() (uint64, error) {
	n := c.cfg.Provider.NowUnix()
	if n == 0 || !validUnixTime(n) || n < c.lastNow || n+30 < n || !validUnixTime(n+30) {
		c.terminateLocked()
		return 0, ErrExpired
	}
	c.lastNow = n
	if c.pending && n >= c.expires {
		c.terminateLocked()
		return 0, ErrExpired
	}
	return n, nil
}

func (c *desktopEnrollmentController) terminateLocked() {
	clear(c.key)
	c.key = nil
	c.pending = false
	c.terminal = true
}

func (c *desktopEnrollmentController) signedRequest(ctx context.Context, now uint64) (EnrollmentRequestPayload, []byte, error) {
	var p EnrollmentRequestPayload
	signer := c.cfg.Provider.Signer
	ref := signer.KeyRef()
	public, err := signer.PublicKey(ctx)
	if err != nil || len(public) != ed25519.PublicKeySize || sha256.Sum256(public) != ref.Thumbprint {
		return p, nil, ErrBindingMismatch
	}
	p.ProtocolVersion = enrollmentProtocolVersion
	p.SourceOperator, p.Profile = c.cfg.Provider.SourceOperator, c.cfg.Provider.Profile
	p.DeadlineUnix = now + 30
	if c.pending && c.expires < p.DeadlineUnix {
		p.DeadlineUnix = c.expires
	}
	if _, err = rand.Read(p.RequestID[:]); err != nil {
		return p, nil, err
	}
	p.DeviceSigningKey = EnrollmentDeviceSigningKey{KeyID: ref.ID, Purpose: ref.Purpose, Generation: ref.Generation, Thumbprint: ref.Thumbprint}
	copy(p.DeviceSigningKey.PublicKey[:], public)
	if c.pending && p.DeviceSigningKey != c.signingKey {
		return p, nil, ErrBindingMismatch
	}
	wire, err := SignEnrollmentRequest(ctx, p, signer)
	return p, wire, err
}

func desktopPendingFingerprint(wire, csr []byte, now uint64) ([32]byte, error) {
	_, canonical, err := ParseVerifiedEnrollmentRequest(wire, now)
	if err != nil {
		return [32]byte{}, err
	}
	digest, csrDigest := EnrollmentRequestDigest(canonical), sha256.Sum256(csr)
	var material [64]byte
	copy(material[:32], digest[:])
	copy(material[32:], csrDigest[:])
	return sha256.Sum256(material[:]), nil
}

func desktopIssueProofMessage(fingerprint [32]byte, digest [32]byte, csr []byte) []byte {
	out := []byte("NBSR-ISOLATED-DESKTOP-CSR-PROOF-v1\x00")
	out = append(out, fingerprint[:]...)
	out = append(out, digest[:]...)
	csrDigest := sha256.Sum256(csr)
	return append(out, csrDigest[:]...)
}

func desktopIssueProof(key ed25519.PrivateKey, fingerprint [32]byte, wire, csr []byte, now uint64) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrInvalidAuthority
	}
	_, canonical, err := ParseVerifiedEnrollmentRequest(wire, now)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, desktopIssueProofMessage(fingerprint, EnrollmentRequestDigest(canonical), csr)), nil
}

func (c *desktopEnrollmentController) RequestAccess(ctx context.Context) (desktopLabPending, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out desktopLabPending
	if ctx == nil || ctx.Err() != nil || c.pending || c.terminal {
		return out, ErrNotReady
	}
	n, err := c.clockLocked()
	if err != nil {
		return out, err
	}
	if _, found, err := c.cfg.EnrollmentStore.Load(ctx); err != nil || found {
		c.terminateLocked()
		if err != nil {
			return out, err
		}
		return out, ErrTerminalEnrollment
	}
	_, c.key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		c.terminateLocked()
		return out, err
	}
	c.csr, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "NBSR isolated desktop bootstrap"}}, c.key)
	if err != nil {
		c.terminateLocked()
		return out, err
	}
	req, wire, err := c.signedRequest(ctx, n)
	if err != nil {
		c.terminateLocked()
		return out, err
	}
	fingerprint, err := desktopPendingFingerprint(wire, c.csr, n)
	if err != nil {
		c.terminateLocked()
		return out, err
	}
	code, remote, err := c.exchange.Submit(ctx, wire, c.csr)
	if err != nil || !regexp.MustCompile("^[0-9]{8}$").MatchString(code) || subtle.ConstantTimeCompare(fingerprint[:], remote[:]) != 1 {
		c.terminateLocked()
		if err != nil {
			return out, err
		}
		return out, ErrBindingMismatch
	}
	c.pending, c.expires, c.signingKey, c.fingerprint = true, n+desktopLabApprovalSeconds, req.DeviceSigningKey, fingerprint
	return desktopLabPending{Code: code, Fingerprint: fingerprint, ExpiresUnix: c.expires}, nil
}

func (c *desktopEnrollmentController) CompleteEnrollment(ctx context.Context) (*ClientRuntime, identity.DeviceIdentity, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero identity.DeviceIdentity
	if ctx == nil || ctx.Err() != nil || !c.pending || c.terminal {
		return nil, zero, ErrNotReady
	}
	n, err := c.clockLocked()
	if err != nil {
		return nil, zero, err
	}
	req, wire, err := c.signedRequest(ctx, n)
	if err != nil {
		c.terminateLocked()
		return nil, zero, err
	}
	proof, err := desktopIssueProof(c.key, c.fingerprint, wire, c.csr, n)
	if err != nil {
		c.terminateLocked()
		return nil, zero, err
	}
	der, err := c.exchange.Issue(ctx, wire, c.csr, proof)
	if err != nil {
		// A known verified negative does not start the one-shot enrollment.
		// Ambiguous delivery is terminal, rather than silently trying again.
		if !errors.Is(err, ErrBootstrapUnauthorized) {
			c.terminateLocked()
		}
		return nil, zero, err
	}
	defer c.terminateLocked()
	// Verify at the actual response time, not the pre-signing time. Slow
	// OS-backed keys may legitimately cross a second before issuance.
	verifiedAt, err := c.clockLocked()
	if err != nil || verifiedAt >= req.DeadlineUnix {
		return nil, zero, ErrExpired
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.NotAfter.Unix() > int64(req.DeadlineUnix) || leaf.NotAfter.Unix() > int64(c.expires) {
		return nil, zero, ErrBindingMismatch
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, c.key.Public().(ed25519.PublicKey)) {
		return nil, zero, ErrBindingMismatch
	}
	if _, err = leaf.Verify(x509.VerifyOptions{Roots: c.roots, CurrentTime: time.Unix(int64(verifiedAt), 0), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, zero, ErrBindingMismatch
	}
	runtime, err := newDesktopLabHTTPRuntime(c.cfg, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: c.key})
	if err != nil {
		return nil, zero, err
	}
	device, err := runtime.EnrollInitialOnly(ctx, req)
	if err != nil {
		_ = runtime.Close()
		return nil, zero, err
	}
	// The temporary TLS key is purpose-separated and destroyed on completion.
	// Drop the enrollment transport before wiping its backing private key.
	runtime.mu.Lock()
	err = runtime.enrollment.Close()
	runtime.enrollment = nil
	runtime.mu.Unlock()
	if err != nil {
		_ = runtime.Close()
		return nil, zero, err
	}
	return runtime, device, nil
}

func (c *desktopEnrollmentController) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.terminateLocked()
}

// Local lab exchange. It is not a public or TCP admin endpoint.
func (g *desktopBootstrapLab) Submit(ctx context.Context, wire, csr []byte) (string, [32]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return "", [32]byte{}, ErrBootstrapUnauthorized
	}
	return g.submit(wire, csr)
}

func (g *desktopBootstrapLab) Issue(ctx context.Context, wire, csrRaw, proof []byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || len(proof) != ed25519.SignatureSize {
		return nil, ErrBootstrapUnauthorized
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n, clockOK := g.readNowLocked()
	if !clockOK || !g.approved || g.issued || g.withdrawn || n >= g.expires {
		return nil, ErrBootstrapUnauthorized
	}
	verified, err := g.verifiedRequest(wire, n)
	if err != nil {
		return nil, err
	}
	if verified.Payload().DeviceSigningKey != g.device || sha256.Sum256(csrRaw) != g.csrDigest {
		return nil, ErrBootstrapUnauthorized
	}
	csr, err := desktopLabParseCSR(csrRaw, g.device)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(csr.PublicKey.(ed25519.PublicKey), desktopIssueProofMessage(g.fingerprint, verified.Digest(), csrRaw), proof) {
		return nil, ErrBootstrapUnauthorized
	}
	return g.issueLocked(wire, csrRaw)
}
