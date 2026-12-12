package authority

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Decode the actual ROUTE_OPEN consumed by the Rust gateway. Only the
// enrollment and checkpoint provider are simulated in this development test.
func gatewayInputs(t *testing.T) (ProviderGrant, VerificationContext, *Verifier, []byte, uint64) {
	return gatewayInputsAt(t, 0)
}
func gatewayInputsAt(t *testing.T, start uint64) (ProviderGrant, VerificationContext, *Verifier, []byte, uint64) {
	t.Helper()
	var fixture struct {
		Now  uint64
		Open string `json:"route_open"`
	}
	if err := json.Unmarshal(readRepo(t, "crates", "nbsr-transport", "tests", "fixtures", "connector_gateway_route_development.json"), &fixture); err != nil {
		t.Fatal(err)
	}
	wire, err := hex.DecodeString(fixture.Open)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := decodeCBORExact(wire, defaultCBORLimits())
	if err != nil {
		t.Fatal(err)
	}
	body := envelope.(map[uint64]any)[5].(map[uint64]any)
	if body[5] != uint64(8443) {
		t.Fatal("gateway port drift")
	}
	grant, v, _ := validFrozenGrantCase(t)
	grant.ExactRouteGrant = body[2].([]byte)
	v.Key.ServiceDigest = ServiceDigest(sha256.Sum256([]byte("service.example")))
	if start != 0 {
		fixture.Now = start
	}
	v.Intent.ExpiresAt = fixture.Now + 60
	issuer := frozenIssuer(t)
	issuer.NotBefore = fixture.Now - 60
	issuer.ExpiresAt = fixture.Now + 120
	issuers, err := NewStaticIssuerResolver([]IssuerRecord{issuer})
	if err != nil {
		t.Fatal(err)
	}
	verifier := mustVerifier(t, issuers)
	return grant, v, verifier, wire, fixture.Now
}

func TestStage6GatewayGrantBinding(t *testing.T) {
	ctx := context.Background()
	grant, v, verifier, _, now := gatewayInputs(t)
	device := runtimeTestIdentity()
	device.CredentialNotBefore, device.CredentialExpiresAt = now-60, now+300
	store := NewMemoryEnrollmentStateStore()
	if err := store.Store(ctx, device); err != nil {
		t.Fatal(err)
	}
	clock := &mutableClock{now: now}
	claims := rawClaimsFromVerifiedForTest(v.Checkpoint)
	claims.IssuedAt, claims.FreshUntil = now, now+200
	check := runtimeTestFreshnessVerifierFunc(func(context.Context, ProviderFreshness, FreshnessRequest, uint64) (CheckpointClaims, error) {
		return claims, nil
	})
	gate, err := NewRestartGate(NewMemoryGenerationFloorStore(1024), check, clock, noopObserver{})
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewClientRuntime(ClientRuntimeConfig{SourceOperator: v.Key.SourceOperator, Profile: v.Key.Profile, EnrollmentStore: store, RestartGate: gate, NowUnix: clock.NowUnix,
		ProviderFactory: func(identity.DeviceIdentity) (AuthorityProvider, error) {
			return &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: v.Key.SourceOperator, Profile: v.Key.Profile, Evidence: []byte("fixture")}}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	fresh := runtimeFreshnessRequest(device, now)
	fresh.Profile = v.Key.Profile
	if err = client.StartPersisted(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	bind := func() (RouteBinding, error) { return client.bindRoute(ctx, verifier, grant, v.Key, v.Intent) }
	route, err := bind()
	if err != nil || !route.Ready() {
		t.Fatalf("signed gateway grant: %v", err)
	}
	if !route.Matches("service.example", v.Key.ServiceDigest, v.Intent.Digest, 8443) || route.Matches("service.example", v.Key.ServiceDigest, v.Intent.Digest, 8080) {
		t.Fatal("port binding")
	}
	other := v.Intent
	other.Port = 8080
	key := v.Key
	key.Port = 8080
	if _, err := client.bindRoute(ctx, verifier, grant, key, other); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("unsigned port: %v", err)
	}
	if err := client.Restart(ctx, fresh); err != nil || route.Ready() {
		t.Fatal("old route survived restart", err)
	}
	route, err = bind()
	if err != nil {
		t.Fatal(err)
	}
	clock.set(v.Intent.ExpiresAt)
	if route.Ready() || !client.Ready() {
		t.Fatal("grant and checkpoint deadlines conflated")
	}
	clock.set(now)
	if route.Ready() {
		t.Error("clock rollback restored expired grant")
	}
	claims.Generation++
	claims.Digest[0]++
	claims.RevokedGrants = []RouteGrantDigest{RouteGrantDigest(sha256.Sum256(grant.ExactRouteGrant))}
	if err := client.Refresh(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := bind(); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("old generation: %v", err)
	}
	issuer := frozenIssuer(t)
	issuer.NotBefore, issuer.ExpiresAt = now-60, now+120
	issuer.Generation = uint64(claims.Generation)
	issuers, err := NewStaticIssuerResolver([]IssuerRecord{issuer})
	if err != nil {
		t.Fatal(err)
	}
	verifier = mustVerifier(t, issuers)
	v.Key.AuthorityGeneration = claims.Generation
	grant.AuthorityGeneration, grant.Checkpoint = claims.Generation, claims.Digest
	if _, err := bind(); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked: %v", err)
	}
	if err := client.Restart(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if _, err := bind(); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked after restart: %v", err)
	}
}

// This subprocess owns the test HTTP operator, its result signers and store.
// Only public trust inputs are returned over the parent's private pipe.
type stage6Trust struct {
	Endpoint              string
	Cert                  []byte
	ACP, Enrollment       [32]byte
	ACPKID, EnrollmentKID []byte
	Start                 uint64
}

func TestStage6DevelopmentOperator(t *testing.T) {
	mode := os.Getenv("NBSR_STAGE6_OPERATOR")
	if mode != "development" && mode != "development-current" {
		t.Skip("private development worker")
	}
	var start uint64
	current := mode == "development-current"
	if current {
		start = wallStage6()
		if os.Getenv("NBSR_STAGE6_PAIR") != "" {
			start = localEpoch(t)
		}
	}
	grant, v, _, _, now := gatewayInputsAt(t, start)
	var device identity.DeviceIdentity
	claims := rawClaimsFromVerifiedForTest(v.Checkpoint)
	var enrolled, revoked atomic.Bool
	live := liveFixture()
	var issue func(uint64) ([]byte, error)
	if live {
		if !current || localEpoch(t) != now {
			t.Fatal("live fixture epoch")
		}
		claims.IssuedAt, claims.FreshUntil = now, now+24
		issue = liveGrantIssuer(now, frozenIssuer(t))
	} else if current {
		issue = developmentGrantIssuer(t, grant, now)
	}
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "operator.cbor"), func(_ context.Context, r VerifiedACPRequest) (ACPDecision, error) {
		if r.Operation() != ACPOperationAcquire && r.Operation() != ACPOperationFreshness {
			return ACPDecision{}, ErrBindingMismatch
		}
		if live && (!enrolled.Load() || !validLiveWindow(now, wallStage6())) {
			return ACPDecision{}, ErrNotReady
		}
		if revoked.Load() {
			return ACPDecision{Status: ACPResultStatusRevoked, AuthorityGeneration: claims.Generation}, nil
		}
		d := testSuccessACPDecision(r)
		if live && r.Operation() == ACPOperationFreshness {
			req, ok := r.Freshness()
			if !ok || req.DeviceID != device.ID || req.DeviceGeneration != device.CredentialGeneration {
				return ACPDecision{}, ErrBindingMismatch
			}
			d.Artifact = liveEvidence(claims)
		}
		d.AuthorityGeneration = claims.Generation
		if r.Operation() == ACPOperationAcquire {
			a, ok := r.Acquire()
			if !ok || !stage6ExactRequest(a, v, device) {
				return ACPDecision{}, ErrBindingMismatch
			}
			d.Artifact = grant.ExactRouteGrant
			if current {
				wire, err := issue(wallStage6())
				if err != nil {
					return ACPDecision{}, err
				}
				d.Artifact = wire
			}
		}
		return d, nil
	})
	f.now.Store(now)
	if current {
		f.runtime.nowUnix = wallStage6
	}
	device = f.request.Device
	device.CredentialGeneration = f.requestSigner.KeyRef().Generation
	device.CredentialNotBefore, device.CredentialExpiresAt = now-1, now+600
	f.requestKey.CredentialGeneration = device.CredentialGeneration
	f.requestKey.CredentialNotBefore, f.requestKey.CredentialExpiresAt = device.CredentialNotBefore, device.CredentialExpiresAt
	f.requestKey.NotBefore, f.requestKey.ExpiresAt = now-1, now+600
	f.enrollment.decision = EnrollmentDecision{Status: EnrollmentStatusAccepted, DeviceIdentity: &device}
	if live {
		expected := f.enrollmentRequest()
		f.enrollment.decide = func(_ context.Context, auth BootstrapAuthorization, req VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
			if auth.Subject != "bootstrap-subject" || !allowedLiveEnrollment(req.Payload(), expected, os.Getenv("NBSR_STAGE6_LIVE_TEST")) || !validLiveWindow(now, wallStage6()) || !enrolled.CompareAndSwap(false, true) {
				return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
			}
			return f.enrollment.decision, nil
		}
	}
	server := newHTTP2TLSServer(t, f.runtime.ServeHTTP)
	// httptest's built-in certificate is public. Use a new ephemeral key
	// and pin just this certificate for the lifetime of the worker.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"operator.stage6.test"}, NotBefore: clock.Add(-time.Minute), NotAfter: clock.Add(time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, public, private)
	if err != nil {
		t.Fatal(err)
	}
	server.TLS.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: private}}
	server.StartTLS()
	defer server.Close()
	info := stage6Trust{server.Listener.Addr().String(), der, f.acpSigner.public, f.enrollmentSigner.public, f.acpSigner.kid, f.enrollmentSigner.kid, start}
	if err = json.NewEncoder(os.Stdout).Encode(info); err != nil {
		t.Fatal(err)
	}
	var stop [5]byte
	if live && os.Getenv("NBSR_STAGE6_MATRIX") != "allow" {
		if _, err = io.ReadFull(os.Stdin, stop[:]); err != nil || string(stop[:]) != "deny\n" {
			t.Fatal("missing test revocation")
		}
		revoked.Store(true)
		fmt.Println("denied")
	}
	if _, err = io.ReadFull(os.Stdin, stop[:]); err != nil || string(stop[:]) != "stop\n" {
		t.Fatal("missing shutdown")
	}
	server.Close()
	probe, err := net.Listen("tcp", info.Endpoint)
	if err != nil {
		t.Fatal("operator socket retained")
	}
	if err = probe.Close(); err != nil {
		t.Fatal(err)
	}
}

func stage6Operator(t *testing.T, current bool) (stage6Trust, *tls.Config, func(), func()) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestStage6DevelopmentOperator$", "-test.count=1", "-test.timeout=11s")
	if scope := os.Getenv("NBSR_STAGE6_PAIR"); scope != "" {
		if current {
			localEpoch(t)
		}
		cmd = exec.CommandContext(ctx, filepath.Join(filepath.Dir(executable), "nbsr-operator"), "--profile", "development", "--scope", scope)
		if liveFixture() {
			cmd.ExtraFiles = []*os.File{os.Stdin, os.Stdout}
		}
	} else {
		mode := "development"
		if current {
			mode = "development-current"
		}
		cmd.Env = append(os.Environ(), "NBSR_STAGE6_OPERATOR="+mode)
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(io.LimitReader(output, 8192))
	shutdown := sync.OnceFunc(func() {
		_, sendErr := fmt.Fprintln(input, "stop")
		closeErr := input.Close()
		tail, readErr := io.ReadAll(reader)
		waitErr := cmd.Wait()
		if sendErr != nil || closeErr != nil || readErr != nil || waitErr != nil || !bytes.Equal(bytes.TrimSpace(tail), []byte("PASS")) {
			t.Error("operator shutdown unconfirmed")
		}
	})
	t.Cleanup(shutdown)
	var info stage6Trust
	line, err := reader.ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &info) != nil {
		t.Fatal("operator did not start")
	}
	return info, stage6TLS(t, info), shutdown, func() {
		if _, err := fmt.Fprintln(input, "deny"); err != nil {
			t.Fatal("operator denial")
		}
		line, err := reader.ReadSlice('\n')
		if err != nil || string(line) != "denied\n" {
			t.Fatal("operator denial receipt")
		}
	}
}

func stage6TLS(t *testing.T, info stage6Trust) *tls.Config {
	if liveFixture() {
		acp, enroll := newRecordingOperatorSigner(t, 15, 0x92), newRecordingOperatorSigner(t, 16, 0x93)
		if info.Start != localEpoch(t) || info.ACP != acp.public || info.Enrollment != enroll.public || !bytes.Equal(info.ACPKID, acp.kid) || !bytes.Equal(info.EnrollmentKID, enroll.kid) {
			t.Fatal("operator pin mismatch")
		}
	}
	endpoint, err := netip.ParseAddrPort(info.Endpoint)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		t.Fatal("invalid development endpoint")
	}
	cert, err := x509.ParseCertificate(info.Cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{RootCAs: roots, ServerName: "operator.stage6.test", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}
}

// Stage6HTTPFixture performs explicit enrollment against the separate operator.
// Checkpoint trust and the authority clock are development fixtures.
func Stage6HTTPFixture(t *testing.T) (RouteBinding, RouteIntent, []byte, uint64, func()) {
	t.Helper()
	_, current := os.LookupEnv("NBSR_STAGE6_CURRENT_EPOCH")
	if current {
		localEpoch(t)
	}
	return stage6HTTP(t, current)
}
func stage6HTTP(t *testing.T, current bool) (RouteBinding, RouteIntent, []byte, uint64, func()) {
	info, tlsConfig, stop, revoke := stage6Operator(t, current)
	return stage6Client(t, current, info, tlsConfig, stop, revoke, false)
}

func stage6Client(t *testing.T, current bool, info stage6Trust, tlsConfig *tls.Config, stop, revoke func(), initial bool) (RouteBinding, RouteIntent, []byte, uint64, func()) {
	if current != (info.Start != 0) {
		t.Fatal("operator clock mismatch")
	}
	_, v, verifier, _, now := gatewayInputsAt(t, info.Start)
	claims := rawClaimsFromVerifiedForTest(v.Checkpoint)
	claims.IssuedAt, claims.FreshUntil = now, now+120

	f := &sourceOperatorRuntimeFixture{t: t}
	f.now.Store(now)
	f.requestSigner, f.requestKey.PublicKey, f.requestKey.KID = mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x91, 4)
	f.request = validACPRequest(f.requestSigner.KeyRef())
	device := f.request.Device
	device.CredentialGeneration = f.requestSigner.KeyRef().Generation
	device.CredentialNotBefore, device.CredentialExpiresAt = now-1, now+600
	request := f.enrollmentRequest()
	enrollmentPurpose, err := EnrollmentResultSigningPurpose()
	if err != nil {
		t.Fatal(err)
	}
	acpPurpose, err := ACPResultSigningPurpose()
	if err != nil {
		t.Fatal(err)
	}
	issuers, err := NewStaticIssuerResolver([]IssuerRecord{{KID: info.ACPKID, PublicKey: info.ACP, Purpose: acpPurpose, Profile: request.Profile, SourceOperator: request.SourceOperator, Generation: 1, NotBefore: now - 1, ExpiresAt: now + 600}})
	if err != nil {
		t.Fatal(err)
	}
	check := runtimeTestFreshnessVerifierFunc(func(_ context.Context, s ProviderFreshness, _ FreshnessRequest, _ uint64) (CheckpointClaims, error) {
		expected := []byte("artifact:freshness")
		if liveFixture() {
			expected = liveEvidence(claims)
		}
		if !bytes.Equal(s.Evidence, expected) {
			return CheckpointClaims{}, ErrInvalidAuthority
		}
		return claims, nil
	})
	clock := f.now.Load
	if current {
		clock = wallStage6
	}
	ids := &runtimeRequestIDs{}
	store, floors := NewMemoryEnrollmentStateStore(), NewMemoryGenerationFloorStore(1024)
	if liveFixture() {
		claims.FreshUntil = now + 24
		if !initial {
			restoreLiveEnrollment(t, info, device, claims, store, floors)
			ids.next.Store(100)
		}
	}
	client, err := NewHTTPClientRuntime(HTTPRuntimeConfig{
		Provider:          HTTPProviderConfig{Endpoint: "https://" + info.Endpoint, TLSConfig: tlsConfig, SourceOperator: request.SourceOperator, Profile: request.Profile, Signer: f.requestSigner, ResultIssuers: issuers, RequestIDs: ids, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock},
		EnrollmentIssuers: runtimeEnrollmentResultResolver(request, enrollmentPurpose, info.Enrollment, info.EnrollmentKID, now),
		EnrollmentStore:   store, Floors: floors, Checkpoints: check, Observer: noopObserver{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.Close(); err != nil {
			t.Error(err)
		}
	})
	fresh := runtimeFreshnessRequest(device, now)
	fresh.Profile = request.Profile
	ctx := context.Background()
	if liveFixture() && !initial {
		if err := client.StartPersisted(ctx, fresh); err != nil || !client.Ready() {
			t.Fatal("persisted startup", err)
		}
		fmt.Println("S6_PERSISTED fresh=true")
	} else if err := client.StartInitial(ctx, request, fresh); err != nil {
		t.Fatalf("initial: %v", err)
	}
	if initial {
		persistLiveEnrollment(t, device, claims, store, floors)
		return RouteBinding{}, RouteIntent{}, nil, 0, nil
	}
	v.Key.DeviceID, v.Key.DeviceGeneration = device.ID, device.CredentialGeneration
	route, err := client.AcquireRoute(ctx, verifier, AcquireRequest{Key: v.Key, Intent: v.Intent, Device: device, RequestID: f.request.RequestID, DeadlineUnix: now + 30})
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	return route, v.Intent, append([]byte(nil), route.grant.seal.exactRouteGrant...), now, func() {
		if liveFixture() && os.Getenv("NBSR_STAGE6_MATRIX") != "allow" {
			revoke()
			if err := client.Restart(ctx, fresh); !errors.Is(err, ErrRevoked) || client.Ready() || route.Ready() {
				t.Fatal("signed revocation restart", err)
			}
			fmt.Println("S6_RESTART_REVOKED")
		}
		stop()
		if client.Restart(context.Background(), fresh) == nil || client.Ready() || route.Ready() {
			t.Fatal("lost operator restored admission")
		}
	}
}

func TestStage6HTTPGrant(t *testing.T) {
	route, _, _, _, restartWithoutOperator := Stage6HTTPFixture(t)
	if !route.Ready() {
		t.Fatal("not ready")
	}
	restartWithoutOperator()
}
