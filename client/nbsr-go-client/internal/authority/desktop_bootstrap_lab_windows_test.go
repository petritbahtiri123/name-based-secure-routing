//go:build windows && roadmap_fixture

package authority

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestRoadmapDesktopBootstrapHTTP2WindowsRestart(t *testing.T) {
	ctx := t.Context()
	f, oldServer, cfg, fresh := httpRestartFixture(t)
	oldServer.Close()
	req := f.enrollmentRequest()
	gate, err := newDesktopBootstrapLab(req.SourceOperator, req.Profile, f.now.Load, f.enrollment)
	if err != nil {
		t.Fatal(err)
	}
	f.runtime.bootstrap = gate
	f.runtime.enrollment = gate
	var permit atomic.Bool
	f.authority.mu.Lock()
	f.authority.decide = func(_ context.Context, verified VerifiedACPRequest) (ACPDecision, error) {
		if verified.Operation() != ACPOperationFreshness && !permit.Load() {
			return ACPDecision{Status: ACPResultStatusPolicyDenied, AuthorityGeneration: verified.AuthorityGeneration()}, nil
		}
		return testSuccessACPDecision(verified), nil
	}
	f.authority.mu.Unlock()
	var enrollmentWithCertificate, ordinaryWithCertificate atomic.Int32
	srv := newHTTP2TLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
			if r.URL.Path == "/acp/enroll" {
				enrollmentWithCertificate.Add(1)
			}
			if r.URL.Path == "/acp/authority" {
				ordinaryWithCertificate.Add(1)
			}
		}
		f.runtime.ServeHTTP(w, r)
	})
	srv.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	srv.TLS.ClientCAs = gate.clientCAPool()
	srv.TLS.Time = func() time.Time { return time.Unix(int64(f.now.Load()), 0) }
	srv.StartTLS()
	defer srv.Close()
	cfg.Provider.Endpoint = srv.URL
	cfg.Provider.TLSConfig = testTLSConfig(t, srv)
	cfg.Provider.TLSConfig.Time = srv.TLS.Time
	// Before approval the real ACP server denies enrollment. Do not invoke
	// durable StartInitial while pending; it intentionally has a one-shot fence.
	attempted, err := NewEnrollmentHTTPClient(EnrollmentHTTPClientConfig{Endpoint: srv.URL, TLSConfig: cfg.Provider.TLSConfig,
		SourceOperator: req.SourceOperator, Profile: req.Profile, Signer: cfg.Provider.Signer, ResultIssuers: cfg.EnrollmentIssuers,
		Options: cfg.Provider.Options, NowUnix: cfg.Provider.NowUnix})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = attempted.Enroll(ctx, req); err == nil || f.enrollment.calls.Load() != 0 {
		t.Fatal("unapproved enrollment reached service", err)
	}
	_ = attempted.Close()
	if _, found, err := cfg.EnrollmentStore.Load(ctx); err != nil || found {
		t.Fatal("pending enrollment wrote durable state", err)
	}
	csr, key := desktopLabCSR(t)
	wire := desktopLabWire(t, f, req)
	code, fp, err := gate.submit(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	if err = gate.approve(code, fp); err != nil {
		t.Fatal(err)
	}
	der, err := gate.issue(wire, csr)
	if err != nil {
		t.Fatal(err)
	}
	// The mTLS cert is used exclusively for /acp/enroll, never normal ACP.
	bootstrapTLS := cfg.Provider.TLSConfig.Clone()
	bootstrapTLS.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	wrong, err := NewEnrollmentHTTPClient(EnrollmentHTTPClientConfig{
		Endpoint: srv.URL, TLSConfig: bootstrapTLS, SourceOperator: req.SourceOperator, Profile: req.Profile,
		Signer: cfg.Provider.Signer, ResultIssuers: cfg.EnrollmentIssuers, Options: cfg.Provider.Options, NowUnix: cfg.Provider.NowUnix})
	if err != nil {
		t.Fatal(err)
	}
	mismatched := req
	mismatched.RequestID[1] ^= 0x59
	if _, err = wrong.Enroll(ctx, mismatched); !errors.Is(err, ErrTerminalEnrollment) || f.enrollment.calls.Load() != 0 {
		t.Fatal("valid mTLS certificate authorized a different signed request", err)
	}
	_ = wrong.Close()
	client, err := newDesktopLabHTTPRuntime(cfg, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if client.Ready() {
		t.Fatal("premature readiness")
	}
	if err = client.StartInitial(ctx, req, fresh); err != nil || !client.Ready() {
		t.Fatal("approved real HTTP2 enrollment", err)
	}
	if f.enrollment.calls.Load() != 1 {
		t.Fatal("unexpected enrollment count")
	}
	identity, found, err := cfg.EnrollmentStore.Load(ctx)
	if err != nil || !found || identity.ID != fresh.DeviceID {
		t.Fatal("no durable bound identity", err)
	}
	acquire := f.request
	acquire.RequestID[0] ^= 0x73
	if _, err = client.Acquire(ctx, acquire); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("pairing granted access", err)
	}
	permit.Store(true)
	acquire.RequestID[0] ^= 0x14
	if grant, err := client.Acquire(ctx, acquire); err != nil || len(grant.ExactRouteGrant) == 0 {
		t.Fatal("explicit simulated ACP grant failed", err)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	gate.withdraw()
	permit.Store(false)
	store, err := newFileEnrollmentStateStoreForTest(cfg.EnrollmentStore.(*FileEnrollmentStateStore).paths.Root)
	if err != nil {
		t.Fatal(err)
	}
	cfg.EnrollmentStore = store
	restarted, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if restarted.Ready() {
		t.Fatal("restored readiness without fresh authority")
	}
	if err = restarted.StartPersisted(ctx, fresh); err != nil || !restarted.Ready() {
		t.Fatal("restart failed", err)
	}
	reopened, found, err := store.Load(ctx)
	if err != nil || !found || reopened != identity || f.enrollment.calls.Load() != 1 {
		t.Fatal("identity changed or re-enrolled", err)
	}
	acquire.RequestID[0] ^= 0x31
	if _, err = restarted.Acquire(ctx, acquire); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("prior fixture grant survived restart", err)
	}
	if enrollmentWithCertificate.Load() != 2 || ordinaryWithCertificate.Load() != 0 {
		t.Fatalf("bootstrap certificate crossed enrollment boundary: enrollment=%d ordinary=%d", enrollmentWithCertificate.Load(), ordinaryWithCertificate.Load())
	}
	srv.Close()
	if err = restarted.Restart(ctx, fresh); err == nil || restarted.Ready() {
		t.Fatal("offline restart stayed ready", err)
	}
	if _, err = restarted.Acquire(ctx, acquire); !errors.Is(err, ErrNotReady) {
		t.Fatal("offline acquire was not blocked", err)
	}
}
