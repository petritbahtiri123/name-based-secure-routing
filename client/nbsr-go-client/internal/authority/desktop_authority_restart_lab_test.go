//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestDurableDesktopAuthorityHTTPRestartDeniesNewGrant(t *testing.T) {
	ctx := t.Context()
	_, routeSigner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(routeSigner)
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "unused.cbor"), func(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
		decision := testSuccessACPDecision(req)
		if input, ok := req.Acquire(); ok {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return ACPDecision{}, err
			}
			wire, err := SignDemoRouteGrant(ctx, DemoRouteGrantInput{Key: input.Key, Intent: input.Intent, NotBefore: acpTestNow, Nonce: nonce, KID: []byte("desktop-test-route")}, routeSigner)
			if err != nil {
				return ACPDecision{}, err
			}
			decision.Artifact = wire
		}
		return decision, nil
	})
	f.request.Intent.TargetEdges = []string{"edge-b"}
	f.request.Key.TargetEdgeSetDigest = targetEdgeSetDigest(f.request.Intent.TargetEdges)
	f.request.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
	f, old, cfg, fresh := httpRestartWithStore(t, f, NewMemoryEnrollmentStateStore())
	old.Close()
	if err = f.runtime.Close(); err != nil {
		t.Fatal(err)
	}
	base := cloneACPServerAcquire(f.request)
	base.Device = identity.DeviceIdentity{}
	base.Key.DeviceID = [32]byte{}
	base.Key.DeviceGeneration = 0
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	policyStore, policy, err := provisionDesktopPolicyStore(ctx, stateDir, anchorDir, base, [32]byte(pub), key)
	if err != nil {
		t.Fatal(err)
	}
	idemPath := filepath.Join(root, "active.cbor")
	start := func(store *desktopPolicyStore, state desktopPolicySnapshot, addr string) (*DesktopLabOperator, *SourceOperatorRuntime, *httptest.Server) {
		t.Helper()
		operator, err := newDurableDesktopOperatorLab(base, f.now.Load, f.enrollment, f.authority, store, state)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := &DesktopLabOperator{operator}
		idem := newTestFileIdempotencyStore(t, idemPath, 32, 16<<20)
		config := f.config(idem)
		config.RequestKeys = nil // durable enrolled public key is the only lookup
		runtime, err := wrapped.NewRuntime(config)
		if err != nil {
			t.Fatal(err)
		}
		server := newHTTP2TLSServer(t, wrapped.Handler(runtime).ServeHTTP)
		if addr != "" {
			_ = server.Listener.Close()
			server.Listener, err = net.Listen("tcp4", addr)
			if err != nil {
				t.Fatal(err)
			}
		}
		server.TLS.ClientAuth = tls.VerifyClientCertIfGiven
		server.TLS.ClientCAs = wrapped.ClientCAPool()
		server.TLS.Time = func() time.Time { return time.Unix(int64(f.now.Load()), 0) }
		server.StartTLS()
		t.Cleanup(wrapped.Close)
		t.Cleanup(func() { _ = runtime.Close() })
		t.Cleanup(server.Close)
		return wrapped, runtime, server
	}
	operator, runtime, server := start(policyStore, policy, "")
	cfg.Provider.Endpoint = server.URL
	cfg.Provider.TLSConfig = testTLSConfig(t, server)
	cfg.Provider.TLSConfig.Time = server.TLS.Time
	controller, err := NewDesktopLabController(cfg, operator.ClientCAPool())
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = operator.operator.gate.approve(pending.Code, pending.Fingerprint); err != nil {
		t.Fatal(err)
	}
	client, device, err := controller.CompleteEnrollment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if client.Ready() || device != f.request.Device {
		t.Fatal("unexpected enrollment")
	}
	if err = client.StartPersisted(ctx, fresh); err != nil || !client.Ready() {
		t.Fatal("freshness", err)
	}
	if _, err = operator.DispatchAuthenticatedLocalCommand([]string{"grant", "C", base.Intent.ServiceIdentity}); err != nil {
		t.Fatal(err)
	}
	result, err := client.Acquire(ctx, f.request)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(result.ExactRouteGrant)
	saved, err := policyStore.load(ctx)
	if err != nil || saved.Phase != desktopPolicyIssued || saved.GrantDigest != digest {
		t.Fatal("signed grant escaped persistence", err)
	}
	certHash := sha256.Sum256(server.Certificate().Raw)
	addr := server.Listener.Addr().String()
	endpoint := server.URL
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	operator.Close()
	server.Close()
	if err = runtime.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, snapshot, err := openDesktopPolicyStore(ctx, stateDir, anchorDir, base, [32]byte(pub), key)
	if err != nil || snapshot.Phase != desktopPolicyRevoking || snapshot.Device != device {
		t.Fatal("authority reopen", err)
	}
	recovered, _, server2 := start(reopened, snapshot, addr)
	if server2.URL != endpoint || sha256.Sum256(server2.Certificate().Raw) != certHash {
		t.Fatal("authority endpoint/trust pin changed")
	}
	cfg.Provider.Endpoint = endpoint // same pinned TLS config and issuer records, no re-enrollment
	current, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	if err = current.StartPersisted(ctx, fresh); err != nil || !current.Ready() {
		t.Fatal("same enrolled key did not obtain fresh ACP", err)
	}
	request := f.request
	request.RequestID[0] ^= 0x7f
	if _, err = current.Acquire(ctx, request); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("new grant after authority restart", err)
	}
	if _, err = recovered.DispatchAuthenticatedLocalCommand([]string{"grant", "C", base.Intent.ServiceIdentity}); err == nil {
		t.Fatal("old issued grant reapproved before gateway acknowledgement")
	}
	if !recovered.operator.pendingRevocation(digest) {
		t.Fatal("exact old grant not pending signed gateway acknowledgement")
	}
	if f.enrollment.calls.Load() != 1 {
		t.Fatal("authority restart reenrolled device")
	}
	t.Log("actual HTTP/2 authority runtime reopened same endpoint/TLS pin, enrolled public key and old grant digest; fresh ACP succeeded, new grant denied; gateway acknowledgement still pending")
}
