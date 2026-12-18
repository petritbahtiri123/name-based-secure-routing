package authority

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestSingleScopeFloorFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(idempotencyTestRoot(t), "operator-floor.json")
	const operator, profile = "operator", "private-app"
	floor := SignedGenerationFloor{SourceOperator: operator, Profile: profile, Generation: 1,
		Checkpoint: CheckpointDigest{1}, SignedEvidence: []byte("test evidence; not a signature")}
	store := singleScopeFloorFile{path: path, sourceOperator: operator, profile: profile}
	if _, err := store.Load(ctx, operator, profile); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("missing floor must not mean pristine: %v", err)
	}
	if err := store.StoreHigher(ctx, floor); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("normal update must not provision missing floor: %v", err)
	}
	wire, err := json.Marshal(floor)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	next := floor
	next.Generation, next.Checkpoint = 2, CheckpointDigest{2}
	if err := store.StoreHigher(ctx, next); err != nil {
		t.Fatal(err)
	}
	reopened := singleScopeFloorFile{path: path, sourceOperator: operator, profile: profile}
	got, err := reopened.Load(ctx, operator, profile)
	if err != nil || !sameSignedGenerationFloor(got, next) {
		t.Fatalf("reopen failed: %v", err)
	}
	if err := reopened.StoreHigher(ctx, next); err != nil {
		t.Fatalf("exact retry: %v", err)
	}
	if err := reopened.StoreHigher(ctx, floor); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("older floor: %v", err)
	}
	conflict := next
	conflict.Checkpoint = CheckpointDigest{3}
	if err := reopened.StoreHigher(ctx, conflict); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("conflict: %v", err)
	}
	if _, err := reopened.Load(ctx, operator, "other-app"); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("scope: %v", err)
	}
	lock, err := acquireIdempotencyFileLock(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	_, busy := reopened.Load(ctx, operator, profile)
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(busy, ErrStorageBusy) {
		t.Fatalf("busy: %v", busy)
	}
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := reopened.StoreHigher(ctx, next); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("corrupt floor: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "{}" {
		t.Fatalf("rewrote corrupt floor: %v", err)
	}
}

func TestHTTPClientRuntimeReopensRetainedFloor(t *testing.T) {
	ctx := context.Background()
	fixture, _, config, freshness := httpRestartFixture(t)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var testCase atomic.Int32
	fixture.authority.mu.Lock()
	fixture.authority.decide = func(_ context.Context, request VerifiedACPRequest) (ACPDecision, error) {
		decision := testSuccessACPDecision(request)
		input, ok := request.Freshness()
		if !ok {
			return decision, nil
		}
		if testCase.Load() == 2 {
			input.DeviceID[0] ^= 1
		}
		payload, err := json.Marshal(signedFloorTestPayload{
			Request: input, Generation: decision.AuthorityGeneration, Issued: fixture.now.Load(),
		})
		if err != nil {
			return ACPDecision{}, err
		}
		sig := ed25519.Sign(private, floorTestSignatureInput(payload))
		if testCase.Load() == 1 {
			sig[0] ^= 1
		}
		decision.Artifact = append(sig, payload...)
		return decision, nil
	}
	fixture.authority.mu.Unlock()
	config.Checkpoints = signedFloorTestVerifier{public}

	path := filepath.Join(idempotencyTestRoot(t), "authority-floor.json")
	floor := singleScopeFloorFile{path: path, sourceOperator: freshness.SourceOperator, profile: freshness.Profile}
	seed := testFloor(1)
	seed.SourceOperator, seed.Profile = freshness.SourceOperator, freshness.Profile
	wire, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, wire, 0600); err != nil {
		t.Fatal(err)
	}
	config.Floors = floor
	freshness.AfterGeneration, freshness.AfterCheckpoint = seed.Generation, seed.Checkpoint

	first, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := first.StartInitial(ctx, fixture.enrollmentRequest(), freshness); err != nil || !first.Ready() {
		t.Fatalf("initial startup: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	check := func(expected AuthorityGeneration) {
		t.Helper()
		got, err := floor.Load(ctx, freshness.SourceOperator, freshness.Profile)
		if err != nil || got.Generation != expected {
			t.Fatalf("floor=%d, err=%v; expected %d", got.Generation, err, expected)
		}
	}
	check(2)
	freshness.AfterGeneration, freshness.AfterCheckpoint = 2, testCheckpoint(2)

	oldEnrollmentStore := config.EnrollmentStore.(*FileEnrollmentStateStore)
	config.EnrollmentStore, err = newFileEnrollmentStateStoreForTest(oldEnrollmentStore.paths.Root)
	if err != nil {
		t.Fatal(err)
	}
	config.Floors = singleScopeFloorFile{path: path, sourceOperator: freshness.SourceOperator, profile: freshness.Profile}
	restarted, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if restarted.Ready() {
		t.Fatal("reopen must require fresh evidence")
	}
	if err := restarted.StartPersisted(ctx, freshness); err != nil || !restarted.Ready() {
		t.Fatalf("restarted startup: %v", err)
	}
	check(3)
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}

	freshness.AfterGeneration, freshness.AfterCheckpoint = 3, testCheckpoint(3)
	for i, want := range []error{ErrInvalidAuthority, ErrBindingMismatch} {
		testCase.Store(int32(i + 1))
		invalid, err := NewHTTPClientRuntime(config)
		if err != nil {
			t.Fatal(err)
		}
		defer invalid.Close()
		if err := invalid.StartPersisted(ctx, freshness); !errors.Is(err, want) || invalid.Ready() {
			t.Fatalf("case %d resulted in ready=%v err=%v", i, invalid.Ready(), err)
		}
		check(3)
		if err := invalid.Close(); err != nil {
			t.Fatal(err)
		}
	}
	testCase.Store(0)

	// The fixture owns this path. Missing retained state must block startup.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	missing, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer missing.Close()
	if err := missing.StartPersisted(ctx, freshness); !errors.Is(err, ErrFloorInvalid) || missing.Ready() {
		t.Fatalf("missing floor resulted in ready=%v err=%v", missing.Ready(), err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restart recreated state: %v", err)
	}
}

// Test-only artifact framing. This is not an approved protocol format or runtime verifier.
type signedFloorTestPayload struct {
	Request    FreshnessRequest
	Generation AuthorityGeneration
	Issued     uint64
}

type signedFloorTestVerifier struct{ public ed25519.PublicKey }

func floorTestSignatureInput(payload []byte) []byte {
	return append([]byte("nbsr-test-retained-floor-v1\x00"), payload...)
}

func (v signedFloorTestVerifier) VerifyFreshnessEvidence(_ context.Context, f ProviderFreshness, request FreshnessRequest, _ uint64) (CheckpointClaims, error) {
	if len(f.Evidence) <= ed25519.SignatureSize || f.SourceOperator != request.SourceOperator || f.Profile != request.Profile {
		return CheckpointClaims{}, ErrInvalidAuthority
	}
	sig, payload := f.Evidence[:ed25519.SignatureSize], f.Evidence[ed25519.SignatureSize:]
	if !ed25519.Verify(v.public, floorTestSignatureInput(payload), sig) {
		return CheckpointClaims{}, ErrInvalidAuthority
	}
	var verified signedFloorTestPayload
	if err := json.Unmarshal(payload, &verified); err != nil || verified.Request != request {
		return CheckpointClaims{}, ErrBindingMismatch
	}
	return CheckpointClaims{SourceOperator: request.SourceOperator, Profile: request.Profile,
		Generation: verified.Generation, IssuedAt: verified.Issued, FreshUntil: verified.Issued + 100,
		Digest: testCheckpoint(verified.Generation)}, nil
}
