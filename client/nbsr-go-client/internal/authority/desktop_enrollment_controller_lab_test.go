//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// Exercise real ACP over TLS/h2, while keeping the pre-ACP exchange local to
// the lab test until a reviewed transport is wired to the desktop and shell.
func desktopControllerFixture(t *testing.T) (*sourceOperatorRuntimeFixture, *desktopBootstrapLab, HTTPRuntimeConfig, FreshnessRequest) {
	t.Helper()
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "desktop-controller.cbor"), nil)
	f, gate, cfg, fresh, _ := desktopControllerFixtureWithStore(t, f, NewMemoryEnrollmentStateStore())
	return f, gate, cfg, fresh
}

func desktopControllerFixtureWithStore(t *testing.T, f *sourceOperatorRuntimeFixture, store EnrollmentStateStore) (*sourceOperatorRuntimeFixture, *desktopBootstrapLab, HTTPRuntimeConfig, FreshnessRequest, *httptest.Server) {
	t.Helper()
	f, old, cfg, fresh := httpRestartWithStore(t, f, store)
	old.Close()
	req := f.enrollmentRequest()
	gate, err := newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime.bootstrap, f.runtime.enrollment = gate, gate
	srv := newHTTP2TLSServer(t, desktopLabPairingHandler(gate, f.runtime).ServeHTTP)
	srv.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	srv.TLS.ClientCAs = gate.clientCAPool()
	srv.TLS.Time = func() time.Time { return time.Unix(int64(f.now.Load()), 0) }
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cfg.Provider.Endpoint = srv.URL
	cfg.Provider.TLSConfig = testTLSConfig(t, srv)
	cfg.Provider.TLSConfig.Time = srv.TLS.Time
	// The generic ACP wire fixture's issuer expires after 10 seconds. This
	// desktop fixture models an operator issuer that is valid throughout the
	// approval window; request deadlines remain 30 seconds and are renewed.
	purpose, err := ACPResultSigningPurpose()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Provider.ResultIssuers, err = NewStaticIssuerResolver([]IssuerRecord{{
		KID: f.acpSigner.kid, PublicKey: f.acpSigner.public, Purpose: purpose,
		Profile: req.Profile, SourceOperator: req.SourceOperator, Generation: 1,
		NotBefore: f.now.Load() - 1, ExpiresAt: f.now.Load() + 600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return f, gate, cfg, fresh, srv
}

func TestRoadmapDesktopEnrollmentControllerWaitsForApprovalAndAssignedIdentity(t *testing.T) {
	f, gate, cfg, fresh := desktopControllerFixture(t)
	controller, err := newDesktopEnrollmentController(cfg, gate.clientCAPool(), gate)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(pending.Code) != 8 || pending.Fingerprint == ([32]byte{}) {
		t.Fatal("invalid pairing receipt")
	}
	if _, _, err = controller.CompleteEnrollment(t.Context()); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("unapproved enrollment", err)
	}
	if _, found, err := cfg.EnrollmentStore.Load(t.Context()); err != nil || found || f.enrollment.calls.Load() != 0 {
		t.Fatal("unapproved polling created durable enrollment", err)
	}
	if err = gate.approve(pending.Code, pending.Fingerprint); err != nil {
		t.Fatal(err)
	}
	// A submitted identity request may expire while the operator deliberates.
	// Controller must construct a fresh request, bound to the original CSR/key.
	f.now.Add(31)
	fresh.DeadlineUnix = f.now.Load() + 30
	runtime, device, err := controller.CompleteEnrollment(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if runtime.Ready() || device.ID != f.request.Device.ID || f.enrollment.calls.Load() != 1 || f.authority.callCount() != 0 {
		t.Fatal("controller must return verified assigned identity, not grant or freshness")
	}
	if runtime.enrollment != nil {
		t.Fatal("ephemeral bootstrap transport retained after enrollment")
	}
	if _, _, err = controller.CompleteEnrollment(t.Context()); err == nil {
		t.Fatal("controller completed twice")
	}
	fresh.DeviceID, fresh.DeviceGeneration = device.ID, device.CredentialGeneration
	if err = runtime.StartPersisted(t.Context(), fresh); err != nil || !runtime.Ready() {
		t.Fatal("assigned identity freshness", err)
	}
	if f.enrollment.calls.Load() != 1 || f.authority.callCount() != 1 {
		t.Fatal("unexpected second enrollment or grant")
	}
}

type mismatchedDesktopExchange struct{ *desktopBootstrapLab }

func (x mismatchedDesktopExchange) Submit(ctx context.Context, wire, csr []byte) (string, [32]byte, error) {
	code, fp, err := x.desktopBootstrapLab.Submit(ctx, wire, csr)
	fp[0] ^= 1
	return code, fp, err
}

func TestRoadmapDesktopEnrollmentControllerRejectsMismatchedFingerprint(t *testing.T) {
	f, gate, cfg, _ := desktopControllerFixture(t)
	controller, err := newDesktopEnrollmentController(cfg, gate.clientCAPool(), mismatchedDesktopExchange{gate})
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	if _, err = controller.RequestAccess(t.Context()); err == nil {
		t.Fatal("server fingerprint was trusted blindly")
	}
	if _, _, err = controller.CompleteEnrollment(t.Context()); err == nil {
		t.Fatal("invalid pairing was accepted")
	}
	if _, found, err := cfg.EnrollmentStore.Load(t.Context()); err != nil || found || f.enrollment.calls.Load() != 0 {
		t.Fatal("invalid pairing wrote state", err)
	}
}

func TestRoadmapDesktopBootstrapIssueRequiresTLSKeyProof(t *testing.T) {
	f, gate, _, _ := desktopControllerFixture(t)
	csr, key := desktopLabCSR(t)
	wire := desktopLabWire(t, f, f.enrollmentRequest())
	code, fp, err := gate.Submit(t.Context(), wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = gate.approve(code, fp); err != nil {
		t.Fatal(err)
	}
	if _, err = gate.Issue(t.Context(), wire, csr, make([]byte, 64)); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("copied signed enrollment and CSR authorized issuance without TLS key proof", err)
	}
	proof, err := desktopIssueProof(key, fp, wire, csr, f.now.Load())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = gate.Issue(t.Context(), wire, csr, proof); err != nil {
		t.Fatal("proof-bound issuance", err)
	}
}

// Simulate a real OS-backed signature or delayed issue response crossing wall
// seconds, without changing the signed request deadline or approval window.
type delayedDesktopIssueExchange struct {
	*desktopBootstrapLab
	before, after func()
}

func (x delayedDesktopIssueExchange) Issue(ctx context.Context, wire, csr, proof []byte) ([]byte, error) {
	if x.before != nil {
		x.before()
	}
	der, err := x.desktopBootstrapLab.Issue(ctx, wire, csr, proof)
	if x.after != nil {
		x.after()
	}
	return der, err
}

func TestRoadmapDesktopEnrollmentControllerVerifiesCertificateAtResponseTime(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{false: "delayed-issuance", true: "expired-response"}[late], func(t *testing.T) {
			f, gate, cfg, _ := desktopControllerFixture(t)
			exchange := delayedDesktopIssueExchange{desktopBootstrapLab: gate, before: func() { f.now.Add(3) }}
			if late {
				exchange.after = func() { f.now.Add(27) }
			}
			c, err := newDesktopEnrollmentController(cfg, gate.clientCAPool(), exchange)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			pending, err := c.RequestAccess(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := gate.approve(pending.Code, pending.Fingerprint); err != nil {
				t.Fatal(err)
			}
			runtime, _, err := c.CompleteEnrollment(t.Context())
			if late {
				if !errors.Is(err, ErrExpired) || runtime != nil {
					t.Fatal("expired response accepted", err)
				}
				if _, found, err := cfg.EnrollmentStore.Load(t.Context()); err != nil || found {
					t.Fatal("expired response persisted", err)
				}
				return
			}
			if err != nil {
				t.Fatal("current valid certificate rejected", err)
			}
			defer runtime.Close()
			if runtime.Ready() {
				t.Fatal("enrollment unexpectedly grants access")
			}
		})
	}
}
