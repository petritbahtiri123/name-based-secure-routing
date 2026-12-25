//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestCommissionedLiveSourceProcess(t *testing.T) { runCommissionedLiveSourceProcess(t, false) }
func TestCommissionedIndependentLiveSourceProcess(t *testing.T) {
	runCommissionedLiveSourceProcess(t, true)
}
func runCommissionedLiveSourceProcess(t *testing.T, independent bool, external ...bool) {
	clientProcess := len(external) == 1 && external[0]
	path := os.Getenv("NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_TEST")
	if path == "" {
		t.Skip("requires exact pinned standalone live source")
	}
	raw, e := hex.DecodeString(os.Getenv("NBSR_COMMISSIONED_LIVE_SOURCE_BINARY_SHA256"))
	if e != nil || len(raw) != 32 {
		t.Fatal("invalid pin")
	}
	w := commissionedPinnedWorker{Path: path, SHA256: [32]byte(raw)}
	duration := 110 * time.Second
	if clientProcess {
		duration = 160 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), duration)
	defer cancel()
	root := idempotencyTestRoot(t)
	source := filepath.Join(root, "source")
	gateway := filepath.Join(root, "gateway")
	operatorRoot := filepath.Join(root, "operator")
	for _, p := range []string{source, gateway, operatorRoot} {
		if e = os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	var pins commissionedSourcePins
	var worker commissionedPinnedWorker
	var independentRoot string
	var controller *retentionIndependentClient
	if independent {
		binary := os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST")
		if binary == "" {
			t.Skip("exact independent role required")
		}
		digest, e := hex.DecodeString(os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_SHA256"))
		if e != nil || len(digest) != 32 {
			t.Fatal("missing independent pin")
		}
		worker = commissionedPinnedWorker{Path: binary, SHA256: [32]byte(digest)}
		independentRoot = filepath.Join(root, "independent")
		if e = os.Mkdir(independentRoot, 0700); e != nil {
			t.Fatal(e)
		}
		rp, e := provisionIndependentPinnedRole(ctx, worker, independentRoot)
		if e != nil {
			t.Fatal("independent key provision", e)
		}
		if e = provisionCommissionedPinnedRoleOperation(ctx, w, "source", source, "provision-independent", &pins); e != nil {
			t.Fatal("independent source provision", e)
		}
		if pins[2] != ([32]byte{}) || pins[3] != ([32]byte{}) {
			t.Fatal("local retention pins generated")
		}
		pins[2], pins[3] = rp.Anchor, rp.Clock
	} else if e = provisionCommissionedPinnedRole(ctx, w, "source", source, &pins); e != nil {
		t.Fatal("source provision", e)
	}
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	now := clock()
	cfg := commissionedLiveSourceBootstrap{Source: commissionedSourceBootstrap{Gateway: bytes32ForSeed(0xe1), GatewayDir: filepath.Join(gateway, "authority-v3"), SourcePins: pins, RouteKID: []byte("nbsr-roadmap-test-route")}}
	var signers [2]identity.Signer
	var clients [2]*heldClientTestProcess
	for i := range signers {
		signer, pub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, byte(0x81+i), 4)
		signers[i] = signer
		req := validACPRequest(signer.KeyRef())
		if clientProcess {
			dir := filepath.Join(root, []string{"client-a", "client-b"}[i])
			if e = os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			clients[i] = startHeldClientTestProcess(t, ctx, dir, heldClientProvision{SourceOperator: req.Key.SourceOperator, Profile: req.Key.Profile})
			req = validACPRequest(clients[i].public.Key)
			pub = clients[i].public.Public
		}
		req.Device.ID = bytes32ForSeed(byte(0x81 + i))
		req.Device.CredentialGeneration = req.Device.SigningKey.Generation
		req.Device.CredentialNotBefore, req.Device.CredentialExpiresAt = now-60, now+600
		req.Key.DeviceID, req.Key.DeviceGeneration = req.Device.ID, req.Device.CredentialGeneration
		req.Intent.ExpiresAt, req.DeadlineUnix = now+300, now+30
		req.Workload.CredentialExpiresAt, req.Workload.PolicyExpiresAt = now+600, now+600
		cfg.Source.Devices = append(cfg.Source.Devices, req.Device)
		cfg.Source.Public = append(cfg.Source.Public, pub)
		if i == 0 {
			cfg.Source.Route = cloneACPRequest(req)
			cfg.Source.Route.Device = identity.DeviceIdentity{}
			cfg.Source.Route.Key.DeviceID, cfg.Source.Route.Key.DeviceGeneration = [32]byte{}, 0
		}
	}
	var operatorKeys [2]ed25519.PrivateKey
	for i, name := range []string{"precommission-admin.key", "precommission-auditor.key"} {
		p := filepath.Join(operatorRoot, name)
		pin, e := NewDesktopLabProtectedKey(p)
		if e != nil {
			t.Fatal(e)
		}
		operatorKeys[i], e = OpenDesktopLabProtectedKey(p, pin)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(operatorKeys[i])
		if i == 0 {
			cfg.Admin = pin
		} else {
			cfg.Auditor = pin
		}
	}
	sourceRead, gatewayWrite, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	gatewayRead, sourceWrite, e := os.Pipe()
	if e != nil {
		commissionedCloseFiles(sourceRead, gatewayWrite)
		t.Fatal(e)
	}
	defer commissionedCloseFiles(sourceRead, gatewayWrite, gatewayRead, sourceWrite)
	operation := "serve-live"
	extra := []*os.File{sourceRead, sourceWrite}
	var trustIn, trustOut *os.File
	var supervisorDone chan error
	if independent {
		trustCfg, e := commissionedIndependentRetentionConfig(cfg.Source.Route, pins)
		if e != nil {
			t.Fatal(e)
		}
		controller, e = startRetentionIndependentClient(ctx, worker, independentRoot, trustCfg, retentionIndependentReply{})
		if e != nil {
			t.Fatal(e)
		}
		defer controller.abort()
		var supervisorIn, supervisorOut *os.File
		trustIn, supervisorOut, e = os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		supervisorIn, trustOut, e = os.Pipe()
		if e != nil {
			commissionedCloseFiles(trustIn, supervisorOut)
			t.Fatal(e)
		}
		defer commissionedCloseFiles(trustIn, trustOut, supervisorIn, supervisorOut)
		supervisorDone = make(chan error, 1)
		go func() {
			supervisorDone <- serveCommissionedRetentionSource(ctx, controller, supervisorIn, supervisorOut)
		}()
		extra = append(extra, trustIn, trustOut)
		operation = "serve-live-independent"
	}
	child, e := startCommissionedRoleChild(ctx, w, "source", source, operation, extra, "")
	if e != nil {
		t.Fatal("live start", e)
	}
	defer func() { cancel(); commissionedCloseFiles(child.in, child.out); <-child.done }()
	sourceRead.Close()
	sourceWrite.Close()
	commissionedCloseFiles(trustIn, trustOut)
	if e = child.send(ctx, cfg, commissionedSourceBootstrapMax); e != nil {
		t.Fatal(e)
	}
	var ready commissionedLiveSourceReady
	if e = child.recv(ctx, &ready, commissionedSourceBootstrapMax, 20*time.Second); e != nil {
		t.Fatal("live readiness", e)
	}
	if ready.Op != "enrollment_ready" || ready.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || ready.EnrollmentKey != pins[5] || ready.ACPKey != pins[4] || !commissionedReadyCertificate(ready.TLS, pins[6], "localhost") || len(ready.ClientCAs) != 2 {
		t.Fatal("ready pins")
	}
	if _, e = os.Stat(filepath.Join(source, "state")); !os.IsNotExist(e) {
		t.Fatal("durable state before freeze")
	}
	roots := x509.NewCertPool()
	cert, e := x509.ParseCertificate(ready.TLS)
	if e != nil {
		t.Fatal(e)
	}
	roots.AddCert(cert)
	ca := x509.NewCertPool()
	for _, der := range ready.ClientCAs {
		c, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		ca.AddCert(c)
	}
	ap, _ := ACPResultSigningPurpose()
	ep, _ := EnrollmentResultSigningPurpose()
	if len(ready.ACPKID) != 32 || len(ready.EnrollmentKID) != 32 || sha256.Sum256(ready.ACPKey[:]) != [32]byte(ready.ACPKID) || sha256.Sum256(ready.EnrollmentKey[:]) != [32]byte(ready.EnrollmentKID) {
		t.Fatal("wrong issuer digest")
	}
	rec := func(kid []byte, pin [32]byte, purpose uint16) IssuerRecord {
		return IssuerRecord{KID: kid, PublicKey: pin, Purpose: purpose, SourceOperator: cfg.Source.Route.Key.SourceOperator, Profile: cfg.Source.Route.Key.Profile, Generation: 1, NotBefore: now - 1, ExpiresAt: now + 600}
	}
	issuers, e := NewStaticIssuerResolver([]IssuerRecord{rec(ready.ACPKID, ready.ACPKey, ap), rec(ready.EnrollmentKID, ready.EnrollmentKey, ep)})
	if e != nil {
		t.Fatal(e)
	}
	var controllers [2]*desktopEnrollmentController
	var pending [2]desktopLabPending
	for i, signer := range signers {
		if clientProcess {
			r := clients[i].call(t, "pair", heldClientPairConfig{Endpoint: ready.Endpoint, TLS: ready.TLS, TLSKey: pins[6], ACPKey: pins[4], EnrollmentKey: pins[5], RouteIssuer: pins[1], ClientCAs: ready.ClientCAs, Device: cfg.Source.Devices[i], Route: cfg.Source.Route, RouteKID: cfg.Source.RouteKID}, "pending")
			if r.Pending == nil {
				t.Fatal("client pending proof")
			}
			pending[i] = *r.Pending
			clients[i].call(t, "complete", struct{}{}, "pending")
			continue
		}
		c := HTTPRuntimeConfig{Provider: HTTPProviderConfig{Endpoint: ready.Endpoint, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, SourceOperator: cfg.Source.Route.Key.SourceOperator, Profile: cfg.Source.Route.Key.Profile, Signer: signer, ResultIssuers: issuers, RequestIDs: &runtimeRequestIDs{}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock}, EnrollmentIssuers: issuers, EnrollmentStore: NewMemoryEnrollmentStateStore(), Floors: NewMemoryGenerationFloorStore(1024), Checkpoints: runtimeCheckpointVerifier{}, Observer: noopObserver{}}
		x, e := newDesktopLabHTTPExchange(c.Provider)
		if e != nil {
			t.Fatal(e)
		}
		defer x.Close()
		controllers[i], e = newDesktopEnrollmentController(c, ca, x)
		if e != nil {
			t.Fatal(e)
		}
		defer controllers[i].Close()
		pending[i], e = controllers[i].RequestAccess(ctx)
		if e != nil {
			t.Fatal("request", i, e)
		}
	}
	var seq [2]uint64
	dispatch := func(ix int, op string, owner [32]byte, code string, fp [32]byte, want string) {
		t.Helper()
		seq[ix]++
		pub := cfg.Admin
		if ix == 1 {
			pub = cfg.Auditor
		}
		c := commissionedPreEnrollOperatorCommand{Scope: ready.Scope, Principal: pub, Sequence: seq[ix], Op: op, Owner: owner, Code: code, Fingerprint: fp}
		b, e := commissionedPreEnrollOperatorBytes(c)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(b)
		if e = child.send(ctx, commissionedLiveSourceControl{Command: c, Signature: ed25519.Sign(operatorKeys[ix], b)}, commissionedAdminMaxLine); e != nil {
			t.Fatal(e)
		}
		var reply commissionedLiveSourceReply
		if e = child.recv(ctx, &reply, commissionedAdminMaxLine, 5*time.Second); e != nil || reply.Op != want || reply.Profile != ready.Profile || reply.Principal != pub || reply.Scope != ready.Scope || reply.Sequence != seq[ix] {
			t.Fatal("control", reply.Op, e)
		}
	}
	dispatch(0, "freeze", [32]byte{}, "", [32]byte{}, "rejected")
	dispatch(1, "approve", cfg.Source.Devices[0].ID, pending[0].Code, pending[0].Fingerprint, "rejected")
	for i, p := range pending {
		dispatch(0, "approve", cfg.Source.Devices[i].ID, p.Code, p.Fingerprint, "approved")
		if clientProcess {
			r := clients[i].call(t, "complete", struct{}{}, "enrolled_no_access")
			if r.Device == nil || *r.Device != cfg.Source.Devices[i] {
				t.Fatal("actual client enrollment binding")
			}
			clients[i].call(t, "check", struct{}{}, "enrolled_no_access")
			continue
		}
		rt, d, e := controllers[i].CompleteEnrollment(ctx)
		if e != nil || d != cfg.Source.Devices[i] || rt.Ready() {
			t.Fatal("live enrollment", i, e)
		}
		rt.Close()
		controllers[i].Close()
	}
	// The already enrolled device still cannot access ordinary ACP before freeze.
	if !clientProcess {
		req := cloneACPRequest(cfg.Source.Route)
		req.Device = cfg.Source.Devices[0]
		req.Key.DeviceID = req.Device.ID
		req.Key.DeviceGeneration = req.Device.CredentialGeneration
		req.DeadlineUnix = clock() + 30
		signed, e := SignACPAcquireRequest(ctx, req, signers[0], clock())
		if e != nil {
			t.Fatal(e)
		}
		h, e := newBoundedHTTP2Client(ready.Endpoint, &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, HTTPProviderOptions{MaxAttempts: 1})
		if e != nil {
			t.Fatal(e)
		}
		defer h.Close()
		request, e := http.NewRequestWithContext(ctx, http.MethodPost, ready.Endpoint+"/acp/authority", bytes.NewReader(signed.body))
		if e != nil {
			t.Fatal(e)
		}
		request.Header.Set("Content-Type", "application/cose")
		response, e := h.client.Do(request)
		if e != nil {
			t.Fatal("pre-freeze ACP transport", e)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatal("pre-freeze ACP not explicitly denied", response.StatusCode)
		}
		h.Close()
	}
	dispatch(0, "freeze", [32]byte{}, "", [32]byte{}, "frozen")
	var sourceReady commissionedSourceReady
	if e = child.recv(ctx, &sourceReady, commissionedSourceBootstrapMax, 25*time.Second); e != nil {
		t.Fatal("source ready after verified freeze", e)
	}
	if sourceReady.Op != "source_ready" || sourceReady.ResultKey != pins[4] || sourceReady.Issuer != pins[1] || sourceReady.Revision == 0 || !commissionedReadyCertificate(sourceReady.TLS, pins[6], "localhost") {
		t.Fatal("source readback pins")
	}
	if _, e = os.Stat(filepath.Join(source, "state")); e != nil {
		t.Fatal("durable roster not created after freeze", e)
	}
	u, e := url.Parse(ready.Endpoint)
	if e != nil {
		t.Fatal(e)
	}
	if ready.Endpoint != sourceReady.Endpoint {
		conn, e := net.DialTimeout("tcp", u.Host, 300*time.Millisecond)
		if e == nil {
			conn.Close()
			t.Fatal("previous enrollment endpoint alive")
		}
	}
	if clientProcess {
		if clients[0].public.Key == clients[1].public.Key || clients[0].public.Public == clients[1].public.Public {
			t.Fatal("client identity collision")
		}
		for _, p := range clients {
			p.call(t, "bind", heldClientActiveConfig{Endpoint: sourceReady.Endpoint, TLS: sourceReady.TLS, ResultKey: sourceReady.ResultKey, Issuer: sourceReady.Issuer}, "enrolled_no_access")
			p.call(t, "check", struct{}{}, "policy_denied")
			p.close(t)
		}
		t.Log("two exact OS-protected client processes completed independent mTLS and actual signed ACP denial before grant")
	}
	if independent {
		for _, name := range []string{"keys/retention-anchor.key", "keys/retention-clock.key", "anchor"} {
			if _, e = os.Lstat(filepath.Join(source, name)); !os.IsNotExist(e) {
				t.Fatal("source contains independent role state")
			}
		}
		head := controller.snapshot()
		expectedRevision := sourceReady.Revision
		if clientProcess {
			storeFloor := singleScopeFloorFile{path: filepath.Join(source, "floor", "desktop-policy-floor.json"), sourceOperator: cfg.Source.Route.Key.SourceOperator, profile: cfg.Source.Route.Key.Profile}
			f, e := storeFloor.Load(ctx, storeFloor.sourceOperator, storeFloor.profile)
			if e != nil || f.Generation < sourceReady.Revision || !retentionSourceVerified(head.Record.Body.Config, f) || f.Checkpoint != head.Record.Body.SourceCheckpoint {
				t.Fatal("external client requests did not retain exact signed floor", e)
			}
			expectedRevision = f.Generation
		}
		if head.Record.Body.SourceRevision != expectedRevision || head.Record.Body.Config.SourcePin != pins[0] || head.Record.Body.Config.AnchorPin != pins[2] || head.Record.Body.Config.ClockPin != pins[3] || head.Record.Body.Config.Scope != sourceReady.SourceConfig.Scope {
			t.Fatal("actual external source floor not anchored")
		}
		// Worker loss must fence a real source operation, not merely close its pipes.
		controller.abort()
		frame := commissionedActiveAdminFrame{Scope: commissionedActiveScope(ready.Scope), Principal: cfg.Admin, Command: commissionedAdminCommand{Profile: ready.Profile, Seq: 1, Op: "status"}}
		msg, e := commissionedActiveAdminBytes(frame)
		if e != nil {
			t.Fatal(e)
		}
		frame.Signature = ed25519.Sign(operatorKeys[0], msg)
		clear(msg)
		if e = child.send(ctx, frame, commissionedAdminMaxLine); e != nil {
			t.Fatal(e)
		}
		var reply commissionedAdminReply
		if e = child.recv(ctx, &reply, commissionedAdminMaxLine, 5*time.Second); e == nil {
			t.Fatal("independent worker loss produced source status")
		}
		select {
		case <-child.done:
		case <-time.After(8 * time.Second):
			t.Fatal("source did not fence on independent worker loss")
		}
		if child.err == nil {
			t.Fatal("source treated loss as success")
		}
		select {
		case <-supervisorDone:
		case <-ctx.Done():
			t.Fatal("supervisor not cleaned up")
		}
		t.Log("actual independent source: mTLS freeze, independently verified floor, no local retention keys, worker loss fenced")
		return
	}
	// No gateway commission is simulated. Closing control must end the actual source.
	child.in.Close()
	gatewayWrite.Close()
	select {
	case <-child.done:
	case <-time.After(8 * time.Second):
		t.Fatal("source failed to clean up")
	}
	if child.err == nil {
		t.Fatal("control EOF incorrectly successful")
	}
	t.Log("actual standalone source: two real mTLS identities; signed operator approvals; roster created only after freeze; no gateway or application grant")
}

func TestCommissionedLiveSourceBootstrap(t *testing.T) {
	signer, pub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x91, 4)
	req := validACPRequest(signer.KeyRef())
	req.Device.CredentialGeneration = req.Device.SigningKey.Generation
	cfg := commissionedLiveSourceBootstrap{Source: commissionedSourceBootstrap{Gateway: bytes32ForSeed(0xe0), GatewayDir: filepath.Join(t.TempDir(), "authority-v3"), RouteKID: []byte("test"), Devices: []identity.DeviceIdentity{req.Device}, Public: [][32]byte{pub}}, Admin: bytes32ForSeed(0xf1), Auditor: bytes32ForSeed(0xf2)}
	cfg.Source.Route = cloneACPRequest(req)
	cfg.Source.Route.Device = identity.DeviceIdentity{}
	cfg.Source.Route.Key.DeviceID, cfg.Source.Route.Key.DeviceGeneration = [32]byte{}, 0
	for i := range cfg.Source.SourcePins {
		cfg.Source.SourcePins[i] = bytes32ForSeed(byte(0xe1 + i))
	}
	check := func(c commissionedLiveSourceBootstrap) error {
		b, e := json.Marshal(c)
		if e != nil {
			return e
		}
		_, e = readCommissionedLiveSourceBootstrap(bufio.NewReaderSize(bytes.NewReader(append(b, '\n')), commissionedSourceBootstrapMax))
		return e
	}
	if e := check(cfg); e != nil {
		t.Fatal("valid live bootstrap", e)
	}
	for _, pin := range [][32]byte{{}, cfg.Auditor, cfg.Source.Gateway, cfg.Source.SourcePins[0], pub} {
		bad := cfg
		bad.Admin = pin
		if check(bad) == nil {
			t.Fatal("operator pin collision accepted")
		}
	}
}
