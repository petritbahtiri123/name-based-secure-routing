package authority

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestClientRuntimeRequiresFreshnessBeforeReadyAndAfterRestart(t *testing.T) {
	device := runtimeTestIdentity()
	store := NewMemoryEnrollmentStateStore()
	if err := store.Store(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	provider := &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: "source.operator", Profile: "profile", Evidence: []byte("fresh")}}
	gate, err := NewRestartGate(NewMemoryGenerationFloorStore(1024), runtimeCheckpointVerifier{}, testClock{now: 100}, noopObserver{})
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := NewClientRuntime(ClientRuntimeConfig{
		SourceOperator: "source.operator", Profile: "profile", EnrollmentStore: store,
		ProviderFactory: func(got identity.DeviceIdentity) (AuthorityProvider, error) {
			if got != device {
				t.Fatal("provider constructed with wrong identity")
			}
			return provider, nil
		},
		RestartGate: gate, NowUnix: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if runtime.Ready() {
		t.Fatal("new runtime was ready before startup freshness")
	}
	freshness := runtimeFreshnessRequest(device, 100)
	if err := runtime.StartPersisted(context.Background(), freshness); err != nil {
		t.Fatal(err)
	}
	if !runtime.Ready() || provider.operations()[0] != "freshness" {
		t.Fatalf("startup ready=%v operations=%v", runtime.Ready(), provider.operations())
	}
	request := AcquireRequest{Device: device, Key: AuthorityKey{DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration}}
	if _, err := runtime.Acquire(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Renew(context.Background(), RenewRequest{AcquireRequest: request}); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Restart(context.Background(), freshness); err != nil {
		t.Fatal(err)
	}
	if !runtime.Ready() {
		t.Fatal("runtime did not become ready after restart freshness")
	}
	want := []string{"freshness", "acquire", "renew", "freshness"}
	if got := provider.operations(); len(got) != len(want) {
		t.Fatalf("operations=%v", got)
	} else {
		for index := range want {
			if got[index] != want[index] {
				t.Fatalf("operations=%v", got)
			}
		}
	}
}

func httpRestartFixture(t *testing.T) (*sourceOperatorRuntimeFixture, *httptest.Server, HTTPRuntimeConfig, FreshnessRequest) {
	t.Helper()
	fixture := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "idempotency.cbor"), nil)
	store, _ := newTestFileEnrollmentStateStore(t)
	return httpRestartWithStore(t, fixture, store)
}

func httpRestartWithStore(t *testing.T, fixture *sourceOperatorRuntimeFixture, store EnrollmentStateStore) (*sourceOperatorRuntimeFixture, *httptest.Server, HTTPRuntimeConfig, FreshnessRequest) {
	t.Helper()
	device := copyDeviceIdentity(fixture.request.Device)
	device.CredentialGeneration = fixture.requestSigner.KeyRef().Generation
	fixture.request.Device = device
	fixture.request.Key.DeviceGeneration = device.CredentialGeneration
	fixture.requestKey.CredentialGeneration = device.CredentialGeneration
	var signErr error
	fixture.signed, signErr = SignACPAcquireRequest(context.Background(), fixture.request, fixture.requestSigner, fixture.now.Load())
	if signErr != nil {
		t.Fatal("fixture signing", signErr)
	}
	fixture.enrollment.decision = EnrollmentDecision{Status: EnrollmentStatusAccepted, DeviceIdentity: &device}
	server := newHTTP2TLSServer(t, fixture.runtime.ServeHTTP)
	server.StartTLS()
	t.Cleanup(server.Close)
	enrollmentRequest := fixture.enrollmentRequest()
	enrollmentPurpose, _ := EnrollmentResultSigningPurpose()
	enrollmentIssuers, err := NewStaticIssuerResolver([]IssuerRecord{{
		KID: fixture.enrollmentSigner.kid, PublicKey: fixture.enrollmentSigner.public, Purpose: enrollmentPurpose,
		Profile: enrollmentRequest.Profile, SourceOperator: enrollmentRequest.SourceOperator, Generation: 1,
		NotBefore: fixture.now.Load() - 1, ExpiresAt: fixture.now.Load() + 600,
	}})
	if err != nil {
		t.Fatal(err)
	}

	purpose, err := ACPResultSigningPurpose()
	if err != nil {
		t.Fatal(err)
	}
	config := HTTPRuntimeConfig{
		Provider: HTTPProviderConfig{
			Endpoint: server.URL, TLSConfig: testTLSConfig(t, server), SourceOperator: fixture.request.Key.SourceOperator,
			Profile: fixture.request.Key.Profile, Signer: fixture.requestSigner,
			ResultIssuers: mustACPResultResolver(t, fixture.signed, purpose, fixture.acpSigner.public, fixture.acpSigner.kid),
			RequestIDs:    &runtimeRequestIDs{}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: fixture.now.Load,
		},
		EnrollmentIssuers: enrollmentIssuers, EnrollmentStore: store,
		Floors: NewMemoryGenerationFloorStore(1024), Checkpoints: runtimeCheckpointVerifier{}, Observer: noopObserver{},
	}
	freshness := FreshnessRequest{SourceOperator: fixture.request.Key.SourceOperator, Profile: fixture.request.Key.Profile,
		DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration, DeadlineUnix: fixture.now.Load() + 30}
	return fixture, server, config, freshness
}

func TestClientRuntimeRealHTTP2EnrollmentFreshnessAcquireRenewAndRestart(t *testing.T) {
	fixture, server, config, freshness := httpRestartFixture(t)
	store := config.EnrollmentStore.(*FileEnrollmentStateStore)
	enrollmentRequest := fixture.enrollmentRequest()
	untrusted := config
	untrusted.Provider.TLSConfig = config.Provider.TLSConfig.Clone()
	untrusted.Provider.TLSConfig.RootCAs = nil
	if _, err := NewHTTPClientRuntime(untrusted); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("missing trust: %v", err)
	}
	client, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.StartInitial(context.Background(), enrollmentRequest, freshness); err != nil {
		t.Fatalf("start initial: %#v", err)
	}
	if !client.Ready() {
		t.Fatal("initial enrollment freshness did not establish readiness")
	}
	if _, err := client.Acquire(context.Background(), fixture.request); err != nil {
		t.Fatal(err)
	}
	renew := RenewRequest{AcquireRequest: cloneACPRequest(fixture.request), PreviousGrant: RouteGrantDigest{1}}
	renew.RequestID[0] = 42
	if _, err := client.Renew(context.Background(), renew); err != nil {
		t.Fatal(err)
	}
	if err := client.Refresh(context.Background(), freshness); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	reopenedStore, err := newFileEnrollmentStateStoreForTest(store.paths.Root)
	if err != nil {
		t.Fatal(err)
	}
	config.EnrollmentStore = reopenedStore
	restarted, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if restarted.Ready() {
		t.Fatal("fresh runtime was ready before persisted identity freshness")
	}
	if err := restarted.StartPersisted(context.Background(), freshness); err != nil {
		t.Fatal(err)
	}
	if !restarted.Ready() {
		t.Fatal("restart freshness did not restore readiness")
	}
	operations := fixture.authority.operations()
	want := []ACPOperation{ACPOperationFreshness, ACPOperationAcquire, ACPOperationRenew, ACPOperationFreshness, ACPOperationFreshness}
	if len(operations) != len(want) {
		t.Fatalf("real operations=%v", operations)
	}
	for index := range want {
		if operations[index] != want[index] {
			t.Fatalf("real operations=%v", operations)
		}
	}
	server.Close()
	if err := restarted.Restart(context.Background(), freshness); err == nil || restarted.Ready() {
		t.Fatal("unavailable operator restored readiness")
	}
	if _, err := restarted.Acquire(context.Background(), fixture.request); !errors.Is(err, ErrNotReady) {
		t.Fatalf("acquire following failed restart: %v", err)
	}

}

func TestFileInitialEnrollmentAmbiguousFailureLeavesTerminalPending(t *testing.T) {
	store, statePath := newTestFileEnrollmentStateStore(t)
	digest := [32]byte{1}
	ambiguous := errors.New("ambiguous enrollment transport failure")
	if _, err := store.Initialize(context.Background(), digest, func() (identity.DeviceIdentity, error) {
		return identity.DeviceIdentity{}, ambiguous
	}); !errors.Is(err, ambiguous) {
		t.Fatalf("ambiguous error=%v", err)
	}
	if info, err := os.Stat(statePath); err != nil || info.Size() == 0 {
		t.Fatalf("pending reservation missing: info=%v err=%v", info, err)
	}
	reopened, err := newFileEnrollmentStateStoreForTest(store.paths.Root)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if _, err := reopened.Initialize(context.Background(), digest, func() (identity.DeviceIdentity, error) {
		called = true
		return runtimeTestIdentity(), nil
	}); !errors.Is(err, ErrTerminalEnrollment) {
		t.Fatalf("retry after ambiguous failure=%v", err)
	}
	if called {
		t.Fatal("retry performed outbound enrollment after durable pending reservation")
	}
}

func TestFileInitialEnrollmentFinalReplacementFailureRetainsPending(t *testing.T) {
	store, _ := newTestFileEnrollmentStateStore(t)
	digest := [32]byte{2}
	finalWriteFailure := errors.New("simulated final replacement failure")
	store.replace = func(string, []byte) error { return finalWriteFailure }
	if _, err := store.Initialize(context.Background(), digest, func() (identity.DeviceIdentity, error) {
		return runtimeTestIdentity(), nil
	}); !errors.Is(err, finalWriteFailure) {
		t.Fatalf("final replacement error=%v", err)
	}
	reopened, err := newFileEnrollmentStateStoreForTest(store.paths.Root)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	if _, err := reopened.Initialize(context.Background(), digest, func() (identity.DeviceIdentity, error) {
		called = true
		return runtimeTestIdentity(), nil
	}); !errors.Is(err, ErrTerminalEnrollment) {
		t.Fatalf("retry after final replacement failure=%v", err)
	}
	if called {
		t.Fatal("retry performed outbound enrollment after failed final replacement")
	}
}

func TestClientRuntimeShutdownFailsClosed(t *testing.T) {
	device := runtimeTestIdentity()
	store := NewMemoryEnrollmentStateStore()
	if err := store.Store(context.Background(), device); err != nil {
		t.Fatal(err)
	}
	gate, _ := NewRestartGate(NewMemoryGenerationFloorStore(1024), runtimeCheckpointVerifier{}, testClock{now: 100}, noopObserver{})
	runtime, err := NewClientRuntime(ClientRuntimeConfig{
		SourceOperator: "source.operator", Profile: "profile", EnrollmentStore: store,
		ProviderFactory: func(identity.DeviceIdentity) (AuthorityProvider, error) {
			return &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: "source.operator", Profile: "profile", Evidence: []byte("fresh")}}, nil
		}, RestartGate: gate, NowUnix: func() uint64 { return 100 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runtime.StartPersisted(context.Background(), runtimeFreshnessRequest(device, 100)); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.Ready() {
		t.Fatal("closed runtime remained ready")
	}
	request := AcquireRequest{Device: device, Key: AuthorityKey{DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration}}
	if _, err := runtime.Acquire(context.Background(), request); !errors.Is(err, ErrNotReady) {
		t.Fatalf("acquire after close=%v", err)
	}
	if err := runtime.Restart(context.Background(), runtimeFreshnessRequest(device, 100)); !errors.Is(err, ErrClosed) {
		t.Fatalf("restart after close=%v", err)
	}
}

func TestClientRuntimeInitialEnrollmentPersistsExactlyOnceAndFailsClosed(t *testing.T) {
	request := validEnrollmentRequestPayload()
	payload, err := EncodeEnrollmentRequestPayload(request)
	if err != nil {
		t.Fatal(err)
	}
	result := validEnrollmentResultPayloadBoundToRequest(request, payload, EnrollmentStatusAccepted)
	device := *result.DeviceIdentity
	store := NewMemoryEnrollmentStateStore()
	enrollment := &runtimeEnrollmentClient{result: result}
	provider := &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: "source.operator", Profile: "profile", Evidence: []byte("fresh")}}
	provider.freshness.Profile = request.Profile
	gate, _ := NewRestartGate(NewMemoryGenerationFloorStore(1024), runtimeCheckpointVerifier{}, testClock{now: 1_893_456_010}, noopObserver{})
	runtime, err := NewClientRuntime(ClientRuntimeConfig{
		SourceOperator: "source.operator", Profile: request.Profile, EnrollmentStore: store, Enrollment: enrollment,
		ProviderFactory: func(identity.DeviceIdentity) (AuthorityProvider, error) { return provider, nil },
		RestartGate:     gate, NowUnix: func() uint64 { return 1_893_456_010 },
	})
	if err != nil {
		t.Fatal(err)
	}
	freshness := runtimeFreshnessRequest(device, 1_893_456_010)
	freshness.Profile = request.Profile
	if err := runtime.StartInitial(context.Background(), request, freshness); err != nil {
		t.Fatal(err)
	}
	if !runtime.Ready() || enrollment.calls != 1 {
		t.Fatalf("ready=%v enrollment calls=%d", runtime.Ready(), enrollment.calls)
	}
	if err := runtime.StartInitial(context.Background(), request, freshness); !errors.Is(err, ErrTerminalEnrollment) {
		t.Fatalf("reenrollment error=%v", err)
	}
	if enrollment.calls != 1 {
		t.Fatalf("reenrollment performed %d outbound calls, want exactly 1", enrollment.calls)
	}
	if runtime.Ready() {
		t.Fatal("failed reenrollment left runtime ready")
	}
}

func TestClientRuntimeConcurrentInitialEnrollmentHasOneOutboundWinner(t *testing.T) {
	request := validEnrollmentRequestPayload()
	payload, err := EncodeEnrollmentRequestPayload(request)
	if err != nil {
		t.Fatal(err)
	}
	result := validEnrollmentResultPayloadBoundToRequest(request, payload, EnrollmentStatusAccepted)
	device := *result.DeviceIdentity
	store := NewMemoryEnrollmentStateStore()
	entered := make(chan struct{})
	release := make(chan struct{})
	firstEnrollment := &runtimeBlockingEnrollmentClient{result: result, entered: entered, release: release}
	secondEnrollment := &runtimeEnrollmentClient{result: result}
	newRuntime := func(enrollment EnrollmentClient) *ClientRuntime {
		gate, gateErr := NewRestartGate(NewMemoryGenerationFloorStore(1024), runtimeCheckpointVerifier{}, testClock{now: 1_893_456_010}, noopObserver{})
		if gateErr != nil {
			t.Fatal(gateErr)
		}
		client, runtimeErr := NewClientRuntime(ClientRuntimeConfig{
			SourceOperator: "source.operator", Profile: request.Profile, EnrollmentStore: store, Enrollment: enrollment,
			ProviderFactory: func(identity.DeviceIdentity) (AuthorityProvider, error) {
				return &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: "source.operator", Profile: request.Profile, Evidence: []byte("fresh")}}, nil
			},
			RestartGate: gate, NowUnix: func() uint64 { return 1_893_456_010 },
		})
		if runtimeErr != nil {
			t.Fatal(runtimeErr)
		}
		return client
	}
	freshness := runtimeFreshnessRequest(device, 1_893_456_010)
	freshness.Profile = request.Profile
	first := newRuntime(firstEnrollment)
	second := newRuntime(secondEnrollment)
	firstResult := make(chan error, 1)
	secondResult := make(chan error, 1)
	go func() { firstResult <- first.StartInitial(context.Background(), request, freshness) }()
	<-entered
	go func() { secondResult <- second.StartInitial(context.Background(), request, freshness) }()
	if secondEnrollment.calls != 0 {
		t.Fatalf("competing runtime made %d outbound calls while initialization was reserved", secondEnrollment.calls)
	}
	close(release)
	if err := <-firstResult; err != nil {
		t.Fatalf("first enrollment: %v", err)
	}
	if err := <-secondResult; !errors.Is(err, ErrTerminalEnrollment) {
		t.Fatalf("competing enrollment error=%v", err)
	}
	if firstEnrollment.calls.Load() != 1 || secondEnrollment.calls != 0 {
		t.Fatalf("outbound calls first=%d second=%d", firstEnrollment.calls.Load(), secondEnrollment.calls)
	}
}

type runtimeEnrollmentClient struct {
	result EnrollmentResultPayload
	err    error
	calls  int
}

type runtimeBlockingEnrollmentClient struct {
	result  EnrollmentResultPayload
	entered chan struct{}
	release chan struct{}
	calls   atomic.Uint32
}

func (client *runtimeBlockingEnrollmentClient) Enroll(context.Context, EnrollmentRequestPayload) (EnrollmentResultPayload, error) {
	client.calls.Add(1)
	close(client.entered)
	<-client.release
	return client.result, nil
}
func (*runtimeBlockingEnrollmentClient) Close() error { return nil }

func (client *runtimeEnrollmentClient) Enroll(context.Context, EnrollmentRequestPayload) (EnrollmentResultPayload, error) {
	client.calls++
	return client.result, client.err
}
func (*runtimeEnrollmentClient) Close() error { return nil }

type runtimeRecordingProvider struct {
	mu            sync.Mutex
	freshness     ProviderFreshness
	operationsLog []string
}

func (provider *runtimeRecordingProvider) record(operation string) {
	provider.mu.Lock()
	provider.operationsLog = append(provider.operationsLog, operation)
	provider.mu.Unlock()
}
func (provider *runtimeRecordingProvider) Acquire(context.Context, AcquireRequest) (ProviderGrant, error) {
	provider.record("acquire")
	return ProviderGrant{}, nil
}
func (provider *runtimeRecordingProvider) Renew(context.Context, RenewRequest) (ProviderGrant, error) {
	provider.record("renew")
	return ProviderGrant{}, nil
}
func (provider *runtimeRecordingProvider) Freshness(context.Context, FreshnessRequest) (ProviderFreshness, error) {
	provider.record("freshness")
	return provider.freshness, nil
}
func (*runtimeRecordingProvider) Close() error { return nil }
func (provider *runtimeRecordingProvider) operations() []string {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return append([]string(nil), provider.operationsLog...)
}

type runtimeCheckpointVerifier struct{}

func (runtimeCheckpointVerifier) VerifyFreshnessEvidence(_ context.Context, _ ProviderFreshness, request FreshnessRequest, _ uint64) (CheckpointClaims, error) {
	issued := request.DeadlineUnix - 30
	return CheckpointClaims{SourceOperator: request.SourceOperator, Profile: request.Profile, Generation: request.AfterGeneration + 1, IssuedAt: issued, FreshUntil: issued + 100, Digest: CheckpointDigest{9}}, nil
}

type runtimeRequestIDs struct{ next atomic.Uint32 }

func (source *runtimeRequestIDs) NewRequestID() (RequestID, error) {
	value := source.next.Add(1)
	return RequestID{byte(value), byte(value >> 8), 1}, nil
}

func runtimeTestIdentity() identity.DeviceIdentity {
	return identity.DeviceIdentity{ID: [32]byte{1}, SourceOperatorID: "source.operator", CredentialGeneration: 1,
		CredentialNotBefore: 90, CredentialExpiresAt: 200,
		SigningKey: identity.KeyRef{ID: [32]byte{2}, Purpose: identity.PurposeDeviceACPRequest, Generation: 1, Thumbprint: [32]byte{3}}}
}

func runtimeFreshnessRequest(device identity.DeviceIdentity, now uint64) FreshnessRequest {
	return FreshnessRequest{SourceOperator: device.SourceOperatorID, Profile: "profile", DeviceID: device.ID,
		DeviceGeneration: device.CredentialGeneration, AfterGeneration: 0, DeadlineUnix: now + 30}
}

// Stage 8 exercises a development configuration rollback using the existing
// signed HTTP/2 fixture. The independent floor store outlives each runtime.
// The checkpoint verifier and retained floor store are test doubles.
func TestStage8ConfigRollback(t *testing.T) {
	fixture, _, config, fresh := httpRestartFixture(t)
	ctx := context.Background()
	initial, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	if err := initial.StartInitial(ctx, fixture.enrollmentRequest(), fresh); err != nil {
		t.Fatal(err)
	}
	if !initial.Ready() {
		t.Fatal("initial runtime not ready")
	}
	if err := initial.Close(); err != nil {
		t.Fatal(err)
	}
	root := config.EnrollmentStore.(*FileEnrollmentStateStore).paths.Root
	readIdentity := func() []byte {
		b, err := os.ReadFile(filepath.Join(root, enrollmentStateFileName))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	enrolled := readIdentity()
	floor := func() SignedGenerationFloor {
		f, err := config.Floors.Load(ctx, fresh.SourceOperator, fresh.Profile)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	first := floor()
	fresh.AfterGeneration, fresh.AfterCheckpoint = first.Generation, first.Checkpoint
	reopen := func(c HTTPRuntimeConfig) *ClientRuntime {
		store, err := newFileEnrollmentStateStoreForTest(root)
		if err != nil {
			t.Fatal(err)
		}
		device, found, err := store.Load(ctx)
		if err != nil || !found || device != fixture.request.Device {
			t.Fatal("identity changed")
		}
		c.EnrollmentStore = store
		client, err := NewHTTPClientRuntime(c)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		if client.Ready() {
			t.Fatal("stored identity restored live authority")
		}
		return client
	}

	// Simulate an incompatible verifier in the upgrade. A genuine signed
	// freshness response still cannot pass a failing checkpoint verifier.
	upgrade := config
	rejected := false
	upgrade.Checkpoints = runtimeTestFreshnessVerifierFunc(func(context.Context, ProviderFreshness, FreshnessRequest, uint64) (CheckpointClaims, error) {
		rejected = true
		return CheckpointClaims{}, ErrInvalidAuthority
	})
	candidate := reopen(upgrade)
	if err := candidate.StartPersisted(ctx, fresh); err == nil || !rejected || candidate.Ready() {
		t.Fatal("upgrade did not fail closed")
	}
	if _, err := candidate.Acquire(ctx, fixture.request); !errors.Is(err, ErrNotReady) {
		t.Fatal("attempted use after failed upgrade", err)
	}
	if err := candidate.Close(); err != nil {
		t.Fatal(err)
	}
	if !sameSignedGenerationFloor(first, floor()) || !bytes.Equal(enrolled, readIdentity()) {
		t.Fatal("upgrade changed protected state")
	}

	// Returning to the compatible configuration must require another ACP exchange.
	previous := reopen(config)
	before := len(fixture.authority.operations())
	if err := previous.StartPersisted(ctx, fresh); err != nil || !previous.Ready() {
		t.Fatal("compatible restart", err)
	}
	ops := fixture.authority.operations()
	if len(ops) != before+1 || ops[before] != ACPOperationFreshness {
		t.Fatal("missing fresh ACP")
	}
	higher := floor()
	if higher.Generation <= first.Generation {
		t.Fatal("no floor advance")
	}
	if err := config.Floors.StoreHigher(ctx, first); !errors.Is(err, ErrFloorInvalid) {
		t.Fatal("old floor accepted", err)
	}
	if _, err := previous.Acquire(ctx, fixture.request); err != nil {
		t.Fatal("acquire after rollback", err)
	}
	if err := previous.Close(); err != nil {
		t.Fatal(err)
	}
	if !sameSignedGenerationFloor(higher, floor()) || !bytes.Equal(enrolled, readIdentity()) {
		t.Fatal("rollback changed floor or identity")
	}
}

func TestStage8IncompatibleEnrollmentVersion(t *testing.T) {
	fixture, _, config, fresh := httpRestartFixture(t)
	ctx := context.Background()
	store := config.EnrollmentStore.(*FileEnrollmentStateStore)
	if err := store.Store(ctx, fixture.request.Device); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(store.paths.Root, enrollmentStateFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeCBORExact(raw, defaultCBORLimits())
	if err != nil {
		t.Fatal(err)
	}
	fields := decoded.(map[uint64]any)
	delete(fields, enrollmentStateEnvelopeFieldSignature)
	fields[enrollmentStateEnvelopeFieldVersion] = uint64(enrollmentStateEnvelopeVersion) + 1
	unsigned, err := encodeCBOR(fields)
	if err != nil {
		t.Fatal(err)
	}
	material, err := loadEnrollmentStateIntegrityMaterial(store.integrityKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	fields[enrollmentStateEnvelopeFieldSignature] = material.signEnrollmentStateIntegrity(unsigned)
	future, err := encodeCBOR(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, future, 0600); err != nil {
		t.Fatal(err)
	}
	client, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.StartPersisted(ctx, fresh); err == nil || client.Ready() || len(fixture.authority.operations()) != 0 {
		t.Fatal("incompatible version did not block startup")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, future) {
		t.Fatal("incompatible state changed")
	}
}
