//go:build windows && roadmap_fixture

package authority

import (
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
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

type desktopAuthorityProcessInput struct {
	Root, Addr string
	Pins       [4][32]byte
	Request    AcquireRequest
	Reopen     bool
}
type desktopAuthorityProcessReply struct {
	Addr            string
	Certificate, CA []byte
	PID             int
	Phase           desktopPolicyPhase
	Digest          [32]byte
	Enrollments     int32
	OK              bool
}

var desktopAuthorityKeyNames = [...]string{"anchor.key", "route.key", "acp.key", "enrollment.key"}

func desktopAuthorityProcessWorker(t *testing.T) {
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10))
	enc := json.NewEncoder(os.Stdout)
	var input desktopAuthorityProcessInput
	if dec.Decode(&input) != nil {
		t.Fatal("invalid worker input")
	}
	ctx := t.Context()
	var keys [4]ed25519.PrivateKey
	for i, name := range desktopAuthorityKeyNames {
		key, err := OpenDesktopLabProtectedKey(filepath.Join(input.Root, "keys", name), input.Pins[i])
		if err != nil {
			if enc.Encode(desktopAuthorityProcessReply{}) != nil {
				t.Fatal("write denied")
			}
			return
		}
		keys[i] = key
		defer clear(key)
	}
	base := cloneACPServerAcquire(input.Request)
	base.Device = identity.DeviceIdentity{}
	base.Key.DeviceID = [32]byte{}
	base.Key.DeviceGeneration = 0
	stateDir, anchorDir := filepath.Join(input.Root, "state"), filepath.Join(input.Root, "anchor")
	var store *desktopPolicyStore
	var state desktopPolicySnapshot
	var err error
	if input.Reopen {
		store, state, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, base, input.Pins[0], keys[0])
	} else {
		store, state, err = provisionDesktopPolicyStore(ctx, stateDir, anchorDir, base, input.Pins[0], keys[0])
	}
	if err != nil {
		if enc.Encode(desktopAuthorityProcessReply{}) != nil {
			t.Fatal("write denied")
		}
		return
	}
	now := func() uint64 { return acpTestNow }
	enrollment := &testEnrollmentService{decision: EnrollmentDecision{Status: EnrollmentStatusAccepted, DeviceIdentity: &input.Request.Device}}
	policy := &testAuthorityService{generation: base.Key.AuthorityGeneration, decide: func(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
		decision := testSuccessACPDecision(req)
		if in, ok := req.Acquire(); ok {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return ACPDecision{}, err
			}
			wire, err := SignDemoRouteGrant(ctx, DemoRouteGrantInput{Key: in.Key, Intent: in.Intent, NotBefore: acpTestNow, Nonce: nonce, KID: []byte("desktop-process-route")}, keys[1])
			if err != nil {
				return ACPDecision{}, err
			}
			decision.Artifact = wire
		}
		return decision, nil
	}}
	operator, err := newDurableDesktopOperatorLab(base, now, enrollment, policy, store, state)
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &DesktopLabOperator{operator}
	defer wrapped.Close()
	acpPurpose, _ := ACPResultSigningPurpose()
	enrollPurpose, _ := EnrollmentResultSigningPurpose()
	runtime, err := wrapped.NewRuntime(SourceOperatorRuntimeConfig{
		SourceOperator: base.Key.SourceOperator, Profile: base.Key.Profile, ReplicaCount: 1,
		ACPResultSigner:        &recordingOperatorSigner{purpose: acpPurpose, kid: []byte("desktop-process-acp"), private: keys[2], public: input.Pins[2]},
		EnrollmentResultSigner: &recordingOperatorSigner{purpose: enrollPurpose, kid: []byte("desktop-process-enroll"), private: keys[3], public: input.Pins[3]},
		Idempotency:            newTestFileIdempotencyStore(t, filepath.Join(input.Root, "active.cbor"), 32, 16<<20),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	server := newHTTP2TLSServer(t, wrapped.Handler(runtime).ServeHTTP)
	if input.Addr != "" {
		_ = server.Listener.Close()
		server.Listener, err = net.Listen("tcp4", input.Addr)
		if err != nil {
			t.Fatal(err)
		}
	}
	server.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	server.TLS.ClientCAs = wrapped.ClientCAPool()
	server.TLS.Time = func() time.Time { return time.Unix(int64(acpTestNow), 0) }
	server.StartTLS()
	defer server.Close()
	if enc.Encode(desktopAuthorityProcessReply{Addr: server.Listener.Addr().String(), Certificate: server.Certificate().Raw, CA: operator.gate.ca.Raw, PID: os.Getpid(), OK: true}) != nil {
		t.Fatal("write startup")
	}
	for {
		var words []string
		if dec.Decode(&words) != nil || len(words) == 0 {
			t.Fatal("invalid process command")
		}
		if len(words) == 1 && words[0] == "quit" {
			return
		}
		reply := desktopAuthorityProcessReply{}
		if len(words) == 1 && words[0] == "proof" {
			state, err := store.load(ctx)
			if err == nil {
				reply.OK = true
				reply.Phase = state.Phase
				reply.Digest = state.GrantDigest
				reply.Enrollments = enrollment.calls.Load()
			}
		} else if len(words) == 3 && words[0] == "approve" {
			fp, err := hex.DecodeString(words[2])
			if err == nil && len(fp) == 32 {
				reply.OK = operator.gate.approve(words[1], [32]byte(fp)) == nil
			}
		} else {
			_, err := wrapped.DispatchAuthenticatedLocalCommand(words)
			reply.OK = err == nil
		}
		if enc.Encode(reply) != nil {
			t.Fatal("write reply")
		}
	}
}

type desktopAuthorityChild struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	enc     *json.Encoder
	dec     *json.Decoder
	cancel  context.CancelFunc
	startup desktopAuthorityProcessReply
	done    bool
}

func startDesktopAuthorityChild(t *testing.T, input desktopAuthorityProcessInput) *desktopAuthorityChild {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "desktop-authority-process-worker")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	c := &desktopAuthorityChild{cmd: cmd, in: in, enc: json.NewEncoder(in), dec: json.NewDecoder(out), cancel: cancel}
	t.Cleanup(func() {
		if !c.done {
			cancel()
			_ = cmd.Wait()
		}
	})
	if c.enc.Encode(input) != nil || c.dec.Decode(&c.startup) != nil {
		t.Fatal("authority worker start failed", stderr.String())
	}
	return c
}
func (c *desktopAuthorityChild) call(t *testing.T, words ...string) desktopAuthorityProcessReply {
	t.Helper()
	var r desktopAuthorityProcessReply
	if c.enc.Encode(words) != nil || c.dec.Decode(&r) != nil {
		t.Fatal("authority worker command failed")
	}
	return r
}
func (c *desktopAuthorityChild) stop(t *testing.T) {
	t.Helper()
	if c.startup.OK {
		if c.enc.Encode([]string{"quit"}) != nil {
			t.Fatal("authority worker stop")
		}
	}
	_ = c.in.Close()
	if err := c.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	c.done = true
	c.cancel()
}

func TestDurableDesktopAuthorityOSProcessRestart(t *testing.T) {
	if os.Args[len(os.Args)-1] == "desktop-authority-process-worker" {
		desktopAuthorityProcessWorker(t)
		return
	}
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	keyDir := filepath.Join(root, "keys")
	if err := CreateLocalOperatorDirectory(keyDir); err != nil {
		t.Fatal(err)
	}
	input := desktopAuthorityProcessInput{Root: root}
	for i, name := range desktopAuthorityKeyNames {
		pin, err := NewLocalOperatorKey(filepath.Join(keyDir, name))
		if err != nil {
			t.Fatal(err)
		}
		input.Pins[i] = pin
	}
	deviceRoot := filepath.Join(root, "device")
	deviceStore, err := ProvisionDesktopLabSoftwareIdentity(ctx, deviceRoot, "source.operator", "nbsr-federation-dev-v1")
	if err != nil {
		t.Fatal(err)
	}
	req := validACPRequest(deviceStore.Signer.KeyRef())
	req.Device.ID = req.Device.SigningKey.Thumbprint
	req.Device.CredentialGeneration = req.Device.SigningKey.Generation
	req.Key.DeviceID = req.Device.ID
	req.Key.DeviceGeneration = req.Device.CredentialGeneration
	req.Intent.TargetEdges = []string{"edge-b"}
	req.Key.TargetEdgeSetDigest = targetEdgeSetDigest(req.Intent.TargetEdges)
	req.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
	input.Request = req
	first := startDesktopAuthorityChild(t, input)
	if !first.startup.OK || first.startup.PID == os.Getpid() {
		t.Fatal("authority not in separate process")
	}
	cert, err := x509.ParseCertificate(first.startup.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(first.startup.CA)
	if err != nil {
		t.Fatal(err)
	}
	roots, clientCA := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(cert)
	clientCA.AddCert(ca)
	acpPurpose, _ := ACPResultSigningPurpose()
	enrollmentPurpose, _ := EnrollmentResultSigningPurpose()
	issuer := func(kid string, pub [32]byte, purpose uint16) IssuerRecord {
		return IssuerRecord{KID: []byte(kid), PublicKey: pub, Purpose: purpose, SourceOperator: req.Key.SourceOperator, Profile: req.Key.Profile, Generation: 1, NotBefore: acpTestNow - 1, ExpiresAt: acpTestNow + 600}
	}
	issuers, err := NewStaticIssuerResolver([]IssuerRecord{issuer("desktop-process-acp", input.Pins[2], acpPurpose), issuer("desktop-process-enroll", input.Pins[3], enrollmentPurpose)})
	if err != nil {
		t.Fatal(err)
	}
	cfg := HTTPRuntimeConfig{Provider: HTTPProviderConfig{
		Endpoint: "https://" + first.startup.Addr, TLSConfig: &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0], MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Time: func() time.Time { return time.Unix(int64(acpTestNow), 0) }},
		SourceOperator: req.Key.SourceOperator, Profile: req.Key.Profile, Signer: deviceStore.Signer, ResultIssuers: issuers, RequestIDs: &runtimeRequestIDs{}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: func() uint64 { return acpTestNow }},
		EnrollmentIssuers: issuers, EnrollmentStore: deviceStore.Store, Floors: NewMemoryGenerationFloorStore(1024), Checkpoints: runtimeCheckpointVerifier{}, Observer: noopObserver{}}
	controller, err := NewDesktopLabController(cfg, clientCA)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !first.call(t, "approve", pending.Code, hex.EncodeToString(pending.Fingerprint[:])).OK {
		t.Fatal("approval failed")
	}
	client, device, err := controller.CompleteEnrollment(ctx)
	if err != nil || device != req.Device || client.Ready() {
		t.Fatal("enroll failed", err)
	}
	fresh := FreshnessRequest{SourceOperator: req.Key.SourceOperator, Profile: req.Key.Profile, DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration, DeadlineUnix: acpTestNow + 30}
	if err = client.StartPersisted(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if !first.call(t, "grant", "C", req.Intent.ServiceIdentity).OK {
		t.Fatal("grant failed")
	}
	result, err := client.Acquire(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(result.ExactRouteGrant)
	proof := first.call(t, "proof")
	if !proof.OK || proof.Phase != desktopPolicyIssued || proof.Digest != digest || proof.Enrollments != 1 {
		t.Fatal("issued state not persisted")
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	first.stop(t)
	input.Reopen = true
	input.Addr = first.startup.Addr
	second := startDesktopAuthorityChild(t, input)
	if !second.startup.OK || second.startup.PID == first.startup.PID || second.startup.Addr != input.Addr || !bytes.Equal(second.startup.Certificate, first.startup.Certificate) {
		t.Fatal("restart did not preserve pinned endpoint")
	}
	reopened, err := OpenDesktopLabSoftwareIdentity(ctx, deviceRoot, req.Key.SourceOperator, req.Key.Profile, acpTestNow)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Provider.Signer, cfg.EnrollmentStore = reopened.Signer, reopened.Store
	current, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	if err = current.StartPersisted(ctx, fresh); err != nil || !current.Ready() {
		t.Fatal("fresh ACP after restart", err)
	}
	req.RequestID[0] ^= 0x7f
	if _, err = current.Acquire(ctx, req); !errors.Is(err, ErrPolicyDenied) {
		t.Fatal("new grant after restart", err)
	}
	proof = second.call(t, "proof")
	if !proof.OK || proof.Phase != desktopPolicyRevoking || proof.Digest != digest || proof.Enrollments != 0 || second.call(t, "grant", "C", req.Intent.ServiceIdentity).OK {
		t.Fatal("old digest did not remain pending gateway confirmation")
	}
	if err = current.Close(); err != nil {
		t.Fatal(err)
	}
	second.stop(t)
	// Key custody failures must deny startup before a listener is created.
	path := filepath.Join(keyDir, desktopAuthorityKeyNames[2])
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	blocked := startDesktopAuthorityChild(t, input)
	if blocked.startup.OK {
		t.Fatal("missing issuer key accepted")
	}
	blocked.stop(t)
	if err = writeLocalOperatorKey(path, []byte("damaged")); err != nil {
		t.Fatal(err)
	}
	blocked = startDesktopAuthorityChild(t, input)
	if blocked.startup.OK {
		t.Fatal("damaged issuer key accepted")
	}
	blocked.stop(t)
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err = NewLocalOperatorKey(path); err != nil {
		t.Fatal(err)
	}
	blocked = startDesktopAuthorityChild(t, input)
	if blocked.startup.OK {
		t.Fatal("replacement issuer key accepted")
	}
	blocked.stop(t)
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = writeLocalOperatorKey(path, original); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(root, "anchor", "desktop-policy-floor.json")); err != nil {
		t.Fatal(err)
	}
	blocked = startDesktopAuthorityChild(t, input)
	if blocked.startup.OK {
		t.Fatal("missing retained anchor accepted")
	}
	blocked.stop(t)
	t.Log("two distinct authority OS processes; exact endpoint and TLS certificate, pinned DPAPI issuers and enrolled device; fresh ACP, new grant denied, issued digest pending, missing/corrupt/replaced issuer or anchor refused before bind")
}
