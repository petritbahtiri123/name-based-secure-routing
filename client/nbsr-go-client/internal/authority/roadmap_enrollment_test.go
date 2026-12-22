//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

type roadmapJoinCheck func(*testing.T, uint64, []byte, [32]byte, ed25519.PublicKey, ed25519.PrivateKey, []byte, ed25519.PrivateKey)
type roadmapDesktopJoinCheck func(*testing.T, uint64, []byte, [32]byte, ed25519.PublicKey, ed25519.PrivateKey, []byte, ed25519.PrivateKey, *desktopOperatorLab)

func TestRoadmapInitialEnrollmentBindsGrantAcquire(t *testing.T) {
	roadmapEnrollment(t, nil)
}

func roadmapEnrollment(t *testing.T, join roadmapJoinCheck) {
	t.Helper()
	roadmapEnrollmentWithMode(t, join, nil, false)
}

func roadmapEnrollmentWithDesktopBootstrap(t *testing.T, join roadmapDesktopJoinCheck) {
	t.Helper()
	roadmapEnrollmentWithMode(t, nil, join, true)
}

func roadmapEnrollmentWithMode(t *testing.T, join roadmapJoinCheck, desktopJoin roadmapDesktopJoinCheck, desktopBootstrap bool) {
	t.Helper()
	ctx := t.Context()
	issuerPublic, issuerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofPublic, proofPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := []byte("nbsr-roadmap-test-route")
	var issuedDigest [32]byte
	issued := make(chan [32]byte, 1)
	fixture := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "idempotency.cbor"),
		func(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
			decision := testSuccessACPDecision(req)
			input, ok := req.Acquire()
			if !ok {
				return decision, nil
			}
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return ACPDecision{}, err
			}
			wire, err := SignDemoRouteGrant(ctx, DemoRouteGrantInput{
				Key: input.Key, Intent: input.Intent, NotBefore: acpTestNow, Nonce: nonce, KID: kid,
			}, issuerPrivate)
			if err != nil {
				return ACPDecision{}, err
			}
			decision.Artifact = wire
			issued <- sha256.Sum256(wire)
			return decision, nil
		})
	if join != nil || desktopJoin != nil {
		// Commission the same synthetic route on both sides before grant issuance.
		fixture.request.Intent.TargetEdges = []string{"edge-b"}
		fixture.request.Key.TargetEdgeSetDigest = targetEdgeSetDigest(fixture.request.Intent.TargetEdges)
		fixture.request.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
	}
	fixture.request.Key.ProofThumbprint = sha256.Sum256(proofPublic)
	if fixture.request.Key.ProofThumbprint == ProofKeyThumbprint(fixture.requestSigner.KeyRef().Thumbprint) {
		t.Fatal("transport and enrollment keys must stay distinct")
	}
	store := NewMemoryEnrollmentStateStore()
	fixture, oldServer, config, freshness := httpRestartWithStore(t, fixture, store)
	var client *ClientRuntime
	var assigned identity.DeviceIdentity
	var operator *desktopOperatorLab
	if desktopBootstrap {
		oldServer.Close()
		client, assigned, operator = roadmapDesktopHTTPRuntime(t, fixture, &config)
	} else {
		client, err = NewHTTPClientRuntime(config)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	request := fixture.request
	if _, err = client.Acquire(ctx, request); !errors.Is(err, ErrNotReady) {
		t.Fatalf("grant before freshness activation: %v", err)
	}
	if desktopBootstrap {
		if client.Ready() || len(fixture.authority.operations()) != 0 {
			t.Fatal("enrollment-only activated route")
		}
		freshness.DeviceID, freshness.DeviceGeneration = assigned.ID, assigned.CredentialGeneration
		freshness.AfterGeneration = request.Key.AuthorityGeneration - 1
		if err = client.StartPersisted(ctx, freshness); err != nil {
			t.Fatal(err)
		}
	} else if err = client.StartInitial(ctx, fixture.enrollmentRequest(), freshness); err != nil {
		t.Fatal(err)
	}
	enrolled, found, err := store.Load(context.Background())
	if err != nil || !found || enrolled.ID != request.Device.ID ||
		enrolled.CredentialGeneration != request.Device.CredentialGeneration {
		t.Fatal("enrollment state does not match requested grant identity")
	}
	if desktopBootstrap {
		blocked := cloneACPRequest(request)
		blocked.RequestID[0] ^= 0x63
		if _, err = client.Acquire(ctx, blocked); !errors.Is(err, ErrPolicyDenied) || len(issued) != 0 {
			t.Fatalf("mTLS enrollment alone gave a grant: %v", err)
		}
		if _, err = operator.dispatch([]string{"grant", "C", "wrong.service"}); !errors.Is(err, ErrPolicyDenied) {
			t.Fatal("wrong service was granted", err)
		}
		if _, err = operator.dispatch([]string{"grant", "C", request.Intent.ServiceIdentity}); err != nil {
			t.Fatal("operator grant", err)
		}
	}
	wrong := cloneACPRequest(request)
	wrong.Device.ID[0] ^= 1
	wrong.Key.DeviceID = wrong.Device.ID
	if _, err = client.Acquire(ctx, wrong); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("foreign device grant request: %v", err)
	}
	var grant ProviderGrant
	var routeManager *Manager
	var reservation Reservation
	if desktopBootstrap {
		issuers, issuerErr := NewStaticIssuerResolver([]IssuerRecord{{KID: kid, PublicKey: [32]byte(issuerPublic), Purpose: routeGrantIssuerPurpose, Profile: request.Key.Profile, SourceOperator: request.Key.SourceOperator, Generation: uint64(request.Key.AuthorityGeneration), NotBefore: acpTestNow - 1, ExpiresAt: acpTestNow + 600}})
		if issuerErr != nil {
			t.Fatal(issuerErr)
		}
		verifier, verifyErr := NewVerifier(issuers)
		if verifyErr != nil {
			t.Fatal(verifyErr)
		}
		// Match the bounded limits already used by the demo assembly, rather
		// than validLimits() which deliberately allows only 64 cache bytes.
		limits := Limits{MaxCacheEntries: 8, MaxPending: 4, MaxWaitersPerPending: 4, MaxRequestRecords: 64, MaxCacheBytes: 1 << 20, MaxPendingBytes: 1 << 20, MaxRequestBytes: 1 << 20, MaxGrantBytes: 128 << 10, MaxCheckpointEvidenceBytes: 1024, MaxServiceIdentityBytes: 128}
		routeManager, err = NewManager(limits, runtimeClock(fixture.now.Load), client, verifier, config.Checkpoints, NewMemoryGenerationFloorStore(1024), noopObserver{})
		if err != nil {
			t.Fatal(err)
		}
		defer routeManager.Close()
		evidence, freshErr := client.Freshness(ctx, freshness)
		if freshErr != nil {
			t.Fatal(freshErr)
		}
		if _, err = routeManager.PublishFreshness(ctx, freshness, evidence); err != nil {
			t.Fatal(err)
		}
		reservation, err = routeManager.Acquire(ctx, request)
		if err != nil {
			t.Fatalf("route manager grant: %v", err)
		}
		grant.ExactRouteGrant, err = routeManager.AdmissionMaterialForGeneration(reservation, request.Key.AuthorityGeneration, request.Intent.ServiceIdentity, request.Key.ServiceDigest, request.Key.ProofThumbprint, reservation.RouteGrantDigest(), fixture.now.Load())
	} else {
		grant, err = client.Acquire(ctx, request)
	}
	if err != nil || len(grant.ExactRouteGrant) == 0 {
		t.Fatalf("same enrolled device grant missing: %v", err)
	}
	signed, err := parseRouteGrantSign1(grant.ExactRouteGrant)
	if err != nil {
		t.Fatalf("authority response did not contain a signed RouteGrant: %v", err)
	}
	if !sameKID(signed.kid, kid) || signed.verify([32]byte(issuerPublic)) != nil {
		t.Fatal("RouteGrant signature does not match pinned fixture issuer")
	}
	value, decodeErr := decodeCBORExact(signed.payload, defaultCBORLimits())
	fields, fieldsOK := value.(map[uint64]any)
	if decodeErr != nil || !fieldsOK || fields[0] != uint64(1) ||
		verifyRouteGrantFields(fields, VerificationContext{Key: request.Key, Intent: request.Intent, NowUnix: fixture.now.Load()}) != nil {
		t.Fatal("RouteGrant was not bound to the verified request")
	}
	select {
	case issuedDigest = <-issued:
	default:
		t.Fatal("no signed grant issued")
	}
	if issuedDigest != sha256.Sum256(grant.ExactRouteGrant) {
		t.Fatal("authority and client grant bytes differ")
	}
	operations := fixture.authority.operations()
	want := []ACPOperation{ACPOperationFreshness, ACPOperationAcquire}
	if desktopBootstrap {
		want = []ACPOperation{ACPOperationFreshness, ACPOperationFreshness, ACPOperationAcquire}
	}
	if !slices.Equal(operations, want) {
		t.Fatalf("unexpected authority operations: %v", operations)
	}
	t.Logf("same enrolled device acquired a signed authority RouteGrant; grant_sha256=%x payload_bytes=%d", sha256.Sum256(grant.ExactRouteGrant), len(signed.payload))
	if join != nil || desktopJoin != nil {
		bPublic, bPrivate, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		bKey := request.Key
		bKey.ProofThumbprint = sha256.Sum256(bPublic)
		var nonce [16]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			t.Fatal(e)
		}
		bWire, e := SignDemoRouteGrant(ctx, DemoRouteGrantInput{Key: bKey, Intent: request.Intent, NotBefore: fixture.now.Load(), Nonce: nonce, KID: kid}, issuerPrivate)
		if e != nil {
			t.Fatal(e)
		}
		if desktopJoin != nil {
			desktopJoin(t, fixture.now.Load(), grant.ExactRouteGrant, issuedDigest, issuerPublic, proofPrivate, bWire, bPrivate, operator)
		} else {
			join(t, fixture.now.Load(), grant.ExactRouteGrant, issuedDigest, issuerPublic, proofPrivate, bWire, bPrivate)
		}
	}

	if desktopBootstrap {
		// An application-only case still withdraws new authority grants; only
		// the selective test claims active gateway termination after its receipt.
		if operator.state.Phase != desktopPolicyRevoked && operator.state.Phase != desktopPolicyRevoking {
			if _, err = operator.dispatch([]string{"revoke", "C"}); err != nil {
				t.Fatal("operator revoke", err)
			}
		}
		after := cloneACPRequest(request)
		after.RequestID[1] ^= 0x7d
		if _, err := client.Acquire(ctx, after); !errors.Is(err, ErrPolicyDenied) || len(issued) != 0 {
			t.Fatalf("new grant after policy withdrawal: %v", err)
		}
		if err = routeManager.InvalidateGrant(reservation.RouteGrantDigest()); err != nil {
			t.Fatal(err)
		}
		if _, err = routeManager.AdmissionMaterialForGeneration(reservation, request.Key.AuthorityGeneration, request.Intent.ServiceIdentity, request.Key.ServiceDigest, request.Key.ProofThumbprint, reservation.RouteGrantDigest(), fixture.now.Load()); err == nil {
			t.Fatal("same revoked reservation remained admissible")
		}
		badFreshness := freshness
		badFreshness.DeviceID[0] ^= 1
		if err = client.Refresh(ctx, badFreshness); err == nil {
			t.Fatal("bad runtime freshness accepted")
		}
		if _, err = routeManager.CaptureGeneration(); err == nil {
			t.Fatal("manager retained freshness after runtime failed closed")
		}
		t.Log("joined proof: approved enrollment, sealed manager admission, exact RouteGrant, fresh policy denial and invalidated local admission")
	}
}

func roadmapDesktopHTTPRuntime(t *testing.T, f *sourceOperatorRuntimeFixture, cfg *HTTPRuntimeConfig) (*ClientRuntime, identity.DeviceIdentity, *desktopOperatorLab) {
	t.Helper()
	ctx := t.Context()
	req := f.enrollmentRequest()
	operator, err := newDesktopOperatorLab(f.request, f.now.Load, f.enrollment, f.authority)
	if err != nil {
		t.Fatal(err)
	}
	gate := operator.gate
	f.runtime.bootstrap, f.runtime.enrollment, f.runtime.authority = gate, gate, operator
	srv := newHTTP2TLSServer(t, desktopLabPairingHandler(gate, f.runtime))
	srv.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	srv.TLS.ClientCAs = gate.clientCAPool()
	srv.TLS.Time = func() time.Time { return time.Unix(int64(f.now.Load()), 0) }
	srv.StartTLS()
	t.Cleanup(srv.Close)
	cfg.Provider.Endpoint, cfg.Provider.TLSConfig = srv.URL, testTLSConfig(t, srv)
	cfg.Provider.TLSConfig.Time = srv.TLS.Time
	plain, err := NewEnrollmentHTTPClient(EnrollmentHTTPClientConfig{
		Endpoint: srv.URL, TLSConfig: cfg.Provider.TLSConfig, SourceOperator: req.SourceOperator, Profile: req.Profile,
		Signer: cfg.Provider.Signer, ResultIssuers: cfg.EnrollmentIssuers, Options: cfg.Provider.Options, NowUnix: cfg.Provider.NowUnix,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = plain.Enroll(ctx, req); err == nil || f.enrollment.calls.Load() != 0 {
		t.Fatal("pre-approval enrollment reached delegate", err)
	}
	_ = plain.Close()
	if _, found, err := cfg.EnrollmentStore.Load(ctx); err != nil || found {
		t.Fatal("pre-approval attempt created state", err)
	}
	exchange, err := newDesktopLabHTTPExchange(cfg.Provider)
	if err != nil {
		t.Fatal(err)
	}
	defer exchange.Close()
	controller, err := newDesktopEnrollmentController(*cfg, gate.clientCAPool(), exchange)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = controller.CompleteEnrollment(ctx); !errors.Is(err, ErrBootstrapUnauthorized) || f.enrollment.calls.Load() != 0 {
		t.Fatal("unapproved desktop enrollment", err)
	}
	if _, err = operator.dispatch([]string{"grant", "C", f.request.Intent.ServiceIdentity}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("grant before enrollment", err)
	}
	if _, err = operator.dispatch([]string{"approve", "C", pending.Code}); err == nil {
		t.Fatal("code-only approval succeeded")
	}
	wrong := pending.Fingerprint
	wrong[0] ^= 1
	if _, err = operator.dispatch([]string{"approve", "C", pending.Code, fmt.Sprintf("%x", wrong)}); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("wrong fingerprint approved", err)
	}
	text, err := operator.dispatch([]string{"pending"})
	if err != nil || text != fmt.Sprintf("C pending fingerprint=%x", pending.Fingerprint) {
		t.Fatal("pending mismatch", err)
	}
	if _, err = operator.dispatch([]string{"approve", "C", pending.Code, fmt.Sprintf("%x", pending.Fingerprint)}); err != nil {
		t.Fatal(err)
	}
	if _, err = operator.dispatch([]string{"grant", "C", f.request.Intent.ServiceIdentity}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("approval alone permitted grant", err)
	}
	client, assigned, err := controller.CompleteEnrollment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gate.withdraw)
	return client, assigned, operator
}
