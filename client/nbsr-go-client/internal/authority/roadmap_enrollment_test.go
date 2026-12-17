//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
)

type roadmapJoinCheck func(*testing.T, uint64, []byte, [32]byte, ed25519.PublicKey, ed25519.PrivateKey, []byte, ed25519.PrivateKey)

func TestRoadmapInitialEnrollmentBindsGrantAcquire(t *testing.T) {
	roadmapEnrollment(t, nil)
}

func roadmapEnrollment(t *testing.T, join roadmapJoinCheck) {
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
	if join != nil {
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
	fixture, _, config, freshness := httpRestartWithStore(t, fixture, store)
	client, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	request := fixture.request
	if _, err = client.Acquire(ctx, request); !errors.Is(err, ErrNotReady) {
		t.Fatalf("grant before enrollment: %v", err)
	}
	if err = client.StartInitial(ctx, fixture.enrollmentRequest(), freshness); err != nil {
		t.Fatal(err)
	}
	enrolled, found, err := store.Load(context.Background())
	if err != nil || !found || enrolled.ID != request.Device.ID ||
		enrolled.CredentialGeneration != request.Device.CredentialGeneration {
		t.Fatal("enrollment state does not match requested grant identity")
	}
	wrong := cloneACPRequest(request)
	wrong.Device.ID[0] ^= 1
	wrong.Key.DeviceID = wrong.Device.ID
	if _, err = client.Acquire(ctx, wrong); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("foreign device grant request: %v", err)
	}
	grant, err := client.Acquire(ctx, request)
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
	if len(operations) != 2 || operations[0] != ACPOperationFreshness || operations[1] != ACPOperationAcquire {
		t.Fatal("a rejected request reached the authority")
	}
	t.Logf("same enrolled device acquired a signed authority RouteGrant; grant_sha256=%x payload_bytes=%d", sha256.Sum256(grant.ExactRouteGrant), len(signed.payload))
	if join != nil {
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
		join(t, fixture.now.Load(), grant.ExactRouteGrant, issuedDigest, issuerPublic, proofPrivate, bWire, bPrivate)
	}
}
