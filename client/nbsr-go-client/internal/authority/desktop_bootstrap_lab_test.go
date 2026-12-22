//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"
)

func desktopLabCSR(t *testing.T) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "NBSR isolated lab"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return csr, key
}

func desktopLabWire(t *testing.T, f *sourceOperatorRuntimeFixture, req EnrollmentRequestPayload) []byte {
	t.Helper()
	b, err := SignEnrollmentRequest(t.Context(), req, f.requestSigner)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func desktopLabPeer(t *testing.T, cert []byte, g *desktopBootstrapLab) *http.Request {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: g.clientCAPool(), CurrentTime: time.Unix(int64(g.now()), 0), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, "https://lab.invalid/acp/enroll", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h2", PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
	return req
}

func TestRoadmapDesktopBootstrapPendingBinding(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "desktop-idempotency.cbor"), nil)
	request := f.enrollmentRequest()
	g, err := newDesktopBootstrapLab(request.SourceOperator, request.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := desktopLabCSR(t)
	otherCSR, _ := desktopLabCSR(t)
	wire := desktopLabWire(t, f, request)
	code, fp, err := g.submit(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := g.submit(wire, csr); err == nil {
		t.Fatal("second pending accepted")
	}
	if _, err := g.issue(wire, csr); err == nil {
		t.Fatal("certificate before IT approval")
	}
	if err := g.approve(code, [32]byte{1}); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if err := g.approve(code, fp); err != nil {
		t.Fatal(err)
	}
	if _, err := g.issue(wire, otherCSR); err == nil {
		t.Fatal("replacement CSR accepted")
	}
	f.now.Add(45)
	request.RequestID[0] ^= 0x49
	request.DeadlineUnix = f.now.Load() + 30
	freshWire := desktopLabWire(t, f, request)
	cert, err := g.issue(freshWire, csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.issue(freshWire, csr); err == nil {
		t.Fatal("second issue accepted")
	}
	peer := desktopLabPeer(t, cert, g)
	auth, err := g.AuthorizeInitialEnrollment(t.Context(), peer)
	if err != nil {
		t.Fatal(err)
	}
	noCert := peer.Clone(t.Context())
	noCert.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "h2"}
	if _, err = g.AuthorizeInitialEnrollment(t.Context(), noCert); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("missing client cert not rejected", err)
	}
	old, _, err := authenticateEnrollmentForServer(freshWire, request.SourceOperator, request.Profile, f.now.Load())
	if err != nil {
		t.Fatal(err)
	}
	altered := request
	altered.RequestID[1] ^= 0x21
	bad, _, err := authenticateEnrollmentForServer(desktopLabWire(t, f, altered), request.SourceOperator, request.Profile, f.now.Load())
	if err != nil {
		t.Fatal(err)
	}
	dec, err := g.DecideInitialEnrollment(t.Context(), auth, bad)
	if err != nil || dec.Status != EnrollmentStatusRejected || f.enrollment.calls.Load() != 0 {
		t.Fatalf("different signed digest delegated: %v", err)
	}
	dec, err = g.DecideInitialEnrollment(t.Context(), auth, old)
	if err != nil || dec.Status != EnrollmentStatusAccepted || f.enrollment.calls.Load() != 1 {
		t.Fatalf("approved decision: %v", err)
	}
	dec, err = g.DecideInitialEnrollment(t.Context(), auth, old)
	if err != nil || dec.Status != EnrollmentStatusRejected || f.enrollment.calls.Load() != 1 {
		t.Fatal("duplicate delegated")
	}
	g.withdraw()
	if _, err = g.AuthorizeInitialEnrollment(t.Context(), peer); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("withdrawn enrollment authorized", err)
	}
}

func TestRoadmapDesktopBootstrapExpiryAndAmbiguity(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "expiry-idempotency.cbor"), nil)
	req := f.enrollmentRequest()
	csr, _ := desktopLabCSR(t)
	g, err := newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	wire := desktopLabWire(t, f, req)
	code, fp, err := g.submit(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	f.now.Add(120)
	if err = g.approve(code, fp); err == nil {
		t.Fatal("expired approval accepted")
	}
	if _, err = g.issue(wire, csr); err == nil {
		t.Fatal("expired issue accepted")
	}
	req.DeadlineUnix = f.now.Load() + 30
	req.RequestID[0] ^= 0x73
	g, err = newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	wire = desktopLabWire(t, f, req)
	code, fp, err = g.submit(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = g.approve(code, fp); err != nil {
		t.Fatal(err)
	}
	cert, err := g.issue(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	peer := desktopLabPeer(t, cert, g)
	auth, err := g.AuthorizeInitialEnrollment(t.Context(), peer)
	if err != nil {
		t.Fatal(err)
	}
	verified, _, err := authenticateEnrollmentForServer(wire, req.SourceOperator, req.Profile, f.now.Load())
	if err != nil {
		t.Fatal(err)
	}
	f.enrollment.decide = func(context.Context, BootstrapAuthorization, VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
		return EnrollmentDecision{}, errors.New("simulated ambiguous decision")
	}
	if _, err = g.DecideInitialEnrollment(t.Context(), auth, verified); err == nil {
		t.Fatal("ambiguity swallowed")
	}
	if d, err := g.DecideInitialEnrollment(t.Context(), auth, verified); err != nil || d.Status != EnrollmentStatusRejected || f.enrollment.calls.Load() != 1 {
		t.Fatal("ambiguous decision retried")
	}
	f.now.Add(30)
	if _, err = g.AuthorizeInitialEnrollment(t.Context(), peer); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("expired mTLS approval accepted", err)
	}
	restarted, err := newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.AuthorizeInitialEnrollment(t.Context(), peer); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("restart accepted old approval", err)
	}
}

func TestRoadmapDesktopBootstrapRejectsClockRollback(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "rollback-idempotency.cbor"), nil)
	req := f.enrollmentRequest()
	start := f.now.Load()
	csr, _ := desktopLabCSR(t)
	wire := desktopLabWire(t, f, req)
	g, err := newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	code, fp, err := g.submit(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	f.now.Add(120)
	if err = g.approve(code, fp); err == nil {
		t.Fatal("expired approval accepted")
	}
	f.now.Store(start + 1)
	if err = g.approve(code, fp); err == nil {
		t.Fatal("clock rollback resurrected pending approval")
	}
	g, err = newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	code, fp, err = g.submit(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = g.approve(code, fp); err != nil {
		t.Fatal(err)
	}
	cert, err := g.issue(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	peer := desktopLabPeer(t, cert, g)
	f.now.Store(req.DeadlineUnix)
	if _, err = g.AuthorizeInitialEnrollment(t.Context(), peer); err == nil {
		t.Fatal("expired certificate accepted")
	}
	f.now.Store(start + 2)
	if _, err = g.AuthorizeInitialEnrollment(t.Context(), peer); err == nil {
		t.Fatal("clock rollback resurrected expired certificate")
	}
}
