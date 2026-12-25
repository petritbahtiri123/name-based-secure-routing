//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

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
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedWorkerBootstrap struct {
	Route             AcquireRequest
	Devices           [2]identity.DeviceIdentity
	Public            [2][32]byte
	Gateway, Operator [32]byte
	GatewayDir        string
	SourcePins        *commissionedSourcePins
}
type commissionedWorkerReady struct {
	Op, Profile, Endpoint string
	TLS                   []byte
	ResultKey             [32]byte
	ResultKID             []byte
	Revision              AuthorityGeneration
	SourceConfig          wirepeer.RoadmapACPRetentionConfigV2
	Issuer                [32]byte
}

type denyCommissionedEnrollment struct{}

func (denyCommissionedEnrollment) AuthorizeInitialEnrollment(context.Context, *http.Request) (BootstrapAuthorization, error) {
	return BootstrapAuthorization{}, ErrBootstrapUnauthorized
}
func (denyCommissionedEnrollment) DecideInitialEnrollment(context.Context, BootstrapAuthorization, VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
	return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
}

func TestCommissionedSourceWorker(t *testing.T) {
	profile := os.Getenv("NBSR_COMMISSIONED_SOURCE_TEST_PROFILE")
	if profile == "" {
		t.Skip("explicit pre-enrolled private child only")
	}
	role := os.Getenv("NBSR_COMMISSIONED_SOURCE_TEST_ROLE")
	if profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || (role != "admin" && role != "auditor") {
		t.Fatal("explicit source worker profile required")
	}
	root, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	in := bufio.NewReaderSize(os.Stdin, 32768)
	line, e := in.ReadSlice('\n')
	if e != nil || len(line) > 32768 {
		t.Fatal("bootstrap bounded")
	}
	var cfg commissionedWorkerBootstrap
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if e = d.Decode(&cfg); e != nil {
		t.Fatal(e)
	}
	if e = d.Decode(new(any)); e != io.EOF {
		t.Fatal("bootstrap trailing data")
	}
	joinFlag := os.Getenv("NBSR_COMMISSIONED_SOURCE_TEST_JOIN")
	if joinFlag != "" && joinFlag != "1" {
		t.Fatal("invalid joined source mode")
	}
	joined := joinFlag == "1"
	if joined && (role != "admin" || cfg.GatewayDir == "" || cfg.Operator != ([32]byte{})) || !joined && cfg.GatewayDir != "" {
		t.Fatal("explicit joined source scope required")
	}
	protected := os.Getenv("NBSR_COMMISSIONED_SOURCE_TEST_PROTECTED")
	if protected != "" && protected != "1" || (protected == "1") != (cfg.SourcePins != nil) {
		t.Fatal("explicit protected source mode required")
	}
	ctx := t.Context()
	clock := func() uint64 {
		if joined {
			return uint64(time.Now().Unix())
		}
		return acpTestNow
	}
	now := clock()
	var keys [7]ed25519.PrivateKey
	if cfg.SourcePins != nil {
		keys, e = openCommissionedSourceKeys(filepath.Join(root, "keys"), *cfg.SourcePins)
		if e != nil {
			t.Fatal("protected source key reopen rejected")
		}
	} else {
		for i := range keys {
			_, keys[i], e = ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	for _, k := range keys {
		defer clear(k)
	}
	sk, ik, ak, ck, rk, ek, tlsPrivate := keys[0], keys[1], keys[2], keys[3], keys[4], keys[5], keys[6]
	sp, ip, ap, cp, rp, ep, tlsPub := sk.Public().(ed25519.PublicKey), ik.Public().(ed25519.PublicKey), ak.Public().(ed25519.PublicKey), ck.Public().(ed25519.PublicKey), rk.Public().(ed25519.PublicKey), ek.Public().(ed25519.PublicKey), tlsPrivate.Public().(ed25519.PublicKey)
	store, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "floor"), cfg.Route, [32]byte(sp), &commissionedSourceOpaqueSigner{Signer: sk}, now)
	if e != nil {
		t.Fatal(e)
	}
	for i, device := range cfg.Devices {
		state, e = store.enroll(ctx, state.Revision, now, device, cfg.Public[i])
		if e != nil {
			t.Fatal(e)
		}
	}
	anchorConfig := retentionAnchorConfig{Scope: store.scope, SourceOperator: cfg.Route.Key.SourceOperator, Profile: cfg.Route.Key.Profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
	var clockSequence uint64
	anchorClock := func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
		clockSequence++
		at := clock()
		s := retentionClockSample{Challenge: ch, Sequence: clockSequence, Lower: at, Upper: at + 1}
		s.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(s)))
		return s, nil
	}
	f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
	if e != nil {
		t.Fatal(e)
	}
	anchor, head, e := provisionRetentionAnchor(ctx, filepath.Join(root, "anchor"), anchorConfig, ak, f, anchorClock)
	if e != nil {
		t.Fatal(e)
	}
	kid := []byte("worker-route")
	if joined {
		kid = []byte("nbsr-roadmap-test-route")
	}
	policy, e := newCommissionedSourceAuthority(ctx, store, cfg.Route, &commissionedSourceOpaqueSigner{Signer: ik}, [32]byte(ip), kid, anchor, head.Pin, anchorClock, clock)
	if e != nil {
		t.Fatal(e)
	}
	owners := [][32]byte{cfg.Devices[0].ID, cfg.Devices[1].ID}
	sort.Slice(owners, func(i, j int) bool { return bytes.Compare(owners[i][:], owners[j][:]) < 0 })
	p := wirepeer.RoadmapAuthorityV3Profile{Version: profile, Installation: [16]byte{1}, Scope: store.scope, GatewayScope: [32]byte{1}, Policy: [32]byte(cfg.Route.Key.PolicyHash), SourceOperator: cfg.Route.Key.SourceOperator, SourceProfile: cfg.Route.Key.Profile, Service: cfg.Route.Intent.ServiceIdentity, Operator: cfg.Operator, Gateway: cfg.Gateway, Issuer: [32]byte(ip), Source: [32]byte(sp), Anchor: [32]byte(ap), Clock: [32]byte(cp), OwnerCount: 2}
	copy(p.WideOwners[:], owners)
	var revision AuthorityGeneration = state.Revision
	if !joined {
		_, floor, e := policy.commission(ctx, p)
		if e != nil {
			t.Fatal(e)
		}
		revision = AuthorityGeneration(floor.Generation)
	}
	rkid := sha256.Sum256(rp)
	ekid := sha256.Sum256(ep)
	signer := &recordingOperatorSigner{purpose: 15, kid: rkid[:], private: rk, public: [32]byte(rp)}
	enrollSigner := &recordingOperatorSigner{purpose: 16, kid: ekid[:], private: ek, public: [32]byte(ep)}
	deny := denyCommissionedEnrollment{}
	runtime, e := NewSourceOperatorRuntime(SourceOperatorRuntimeConfig{SourceOperator: p.SourceOperator, Profile: p.SourceProfile, ReplicaCount: 1, RequestKeys: policy, Authority: policy, Bootstrap: deny, Enrollment: deny, ACPResultSigner: signer, EnrollmentResultSigner: enrollSigner, Idempotency: newTestFileIdempotencyStore(t, filepath.Join(root, "acp-idem"), 32, 8<<20), NowUnix: clock})
	if e != nil {
		t.Fatal(e)
	}
	// Same real HTTP/2 ACP runtime as the joined fixture, in this child process.
	server := newHTTP2TLSServer(t, runtime.ServeHTTP)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Minute), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, tlsPub, tlsPrivate)
	if e != nil {
		t.Fatal(e)
	}
	server.TLS.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tlsPrivate}}
	server.StartTLS()
	ready := commissionedWorkerReady{Op: "source_ready", Profile: profile, Endpoint: server.URL, TLS: server.Certificate().Raw, ResultKey: [32]byte(rp), ResultKID: rkid[:], Revision: revision, SourceConfig: wirepeer.RoadmapACPRetentionConfigV2{Scope: anchorConfig.Scope, SourceOperator: anchorConfig.SourceOperator, Profile: anchorConfig.Profile, SourcePin: anchorConfig.SourcePin, AnchorPin: anchorConfig.AnchorPin, ClockPin: anchorConfig.ClockPin}, Issuer: [32]byte(ip)}
	if e = json.NewEncoder(os.Stdout).Encode(ready); e != nil {
		t.Fatal(e)
	}
	var gatewayDone chan error
	if joined {
		gin, gout := os.NewFile(3, "gateway-in"), os.NewFile(4, "gateway-out")
		if gin == nil || gout == nil {
			t.Fatal("gateway pipe missing")
		}
		for _, f := range []*os.File{gin, gout} {
			st, e := f.Stat()
			if e != nil || st.Mode()&os.ModeNamedPipe == 0 {
				t.Fatal("gateway pipe must be inherited")
			}
		}
		gatewayDone = make(chan error, 1)
		go func() {
			defer gin.Close()
			defer gout.Close()
			gatewayDone <- policy.serveCommissionedGatewayPipe(ctx, gin, gout, cfg.GatewayDir, cfg.Gateway)
		}()
	}
	e = policy.serveCommissionedAdminPipe(ctx, in, os.Stdout, role)
	if joined {
		select {
		case ge := <-gatewayDone:
			if ge != nil {
				t.Fatal("gateway pipe rejected")
			}
		case <-ctx.Done():
			t.Fatal("gateway pipe cleanup incomplete")
		}
	}
	server.Close()
	runtime.Close()
	if e != nil {
		t.Fatal("private source pipe rejected")
	}
	os.Exit(0)
}

func TestCommissionedSourceWorkerProcess(t *testing.T) {
	for _, role := range []string{"admin", "auditor", "malformed", "wrong-profile", "missing-profile"} {
		t.Run(role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			exe, e := os.Executable()
			if e != nil {
				t.Fatal(e)
			}
			root := idempotencyTestRoot(t)
			route, a, ap := multiPolicyFixture(t, 0x71)
			_, b, bp := multiPolicyFixture(t, 0x72)
			as, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x71, 4)
			bs, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x72, 4)
			g, _, _ := ed25519.GenerateKey(rand.Reader)
			op, _, _ := ed25519.GenerateKey(rand.Reader)
			boot := commissionedWorkerBootstrap{Route: route, Devices: [2]identity.DeviceIdentity{a, b}, Public: [2][32]byte{ap, bp}, Gateway: [32]byte(g), Operator: [32]byte(op)}
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCommissionedSourceWorker$", "-test.timeout=14s")
			cmd.Dir = root
			for _, k := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"} {
				if v, ok := os.LookupEnv(k); ok {
					cmd.Env = append(cmd.Env, k+"="+v)
				}
			}
			profile := wirepeer.RoadmapAuthorityV3CommissionedProfileName
			childRole := role
			if role == "malformed" || role == "wrong-profile" || role == "missing-profile" {
				childRole = "admin"
			}
			if role == "wrong-profile" {
				profile = "legacy"
			}
			if role != "missing-profile" {
				cmd.Env = append(cmd.Env, "NBSR_COMMISSIONED_SOURCE_TEST_PROFILE="+profile)
			}
			cmd.Env = append(cmd.Env, "NBSR_COMMISSIONED_SOURCE_TEST_ROLE="+childRole)
			stdin, e := cmd.StdinPipe()
			if e != nil {
				t.Fatal(e)
			}
			stdout, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			if cmd.Process.Pid == os.Getpid() {
				t.Fatal("source not a separate child")
			}
			if role == "wrong-profile" || role == "missing-profile" {
				stdin.Close()
				raw, _ := io.ReadAll(io.LimitReader(stdout, 4096))
				e = cmd.Wait()
				if bytes.Contains(raw, []byte("Endpoint")) || (role == "wrong-profile" && e == nil) {
					t.Fatal("unknown/absent profile exposed a worker")
				}
				return
			}
			if e = json.NewEncoder(stdin).Encode(boot); e != nil {
				t.Fatal(e)
			}
			dec := json.NewDecoder(stdout)
			var ready commissionedWorkerReady
			if e = dec.Decode(&ready); e != nil || ready.Op != "source_ready" || ready.Profile != profile || ready.Revision == 0 {
				t.Fatal("worker ready", e, stderr.String())
			}
			if role == "malformed" {
				_, e = io.WriteString(stdin, `{"Op":"status","Op":"grant"}`+"\n")
				if e != nil {
					t.Fatal(e)
				}
				stdin.Close()
				_, _ = io.ReadAll(io.LimitReader(stdout, 4096))
				if e = cmd.Wait(); e == nil {
					t.Fatal("malformed command did not fail closed")
				}
				return
			}
			seq := uint64(0)
			call := func(c commissionedAdminCommand) commissionedAdminReply {
				t.Helper()
				seq++
				c.Seq = seq
				c.Profile = profile
				if e := json.NewEncoder(stdin).Encode(c); e != nil {
					t.Fatal(e)
				}
				var r commissionedAdminReply
				if e := dec.Decode(&r); e != nil || r.Seq != seq {
					t.Fatal("worker reply", e)
				}
				return r
			}
			cert, e := x509.ParseCertificate(ready.TLS)
			if e != nil {
				t.Fatal(e)
			}
			roots := x509.NewCertPool()
			roots.AddCert(cert)
			purpose, e := ACPResultSigningPurpose()
			if e != nil {
				t.Fatal(e)
			}
			issuers, e := NewStaticIssuerResolver([]IssuerRecord{{KID: ready.ResultKID, PublicKey: ready.ResultKey, Purpose: purpose, Profile: route.Key.Profile, SourceOperator: route.Key.SourceOperator, Generation: 1, NotBefore: acpTestNow - 1, ExpiresAt: acpTestNow + 600}})
			if e != nil {
				t.Fatal(e)
			}
			makeProvider := func(s identity.Signer) *HTTPProvider {
				p, e := NewHTTPProvider(HTTPProviderConfig{Endpoint: ready.Endpoint, TLSConfig: &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0], MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, Signer: s, ResultIssuers: issuers, RequestIDs: fixedRequestIDSource{value: RequestID{1}}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: func() uint64 { return acpTestNow }})
				if e != nil {
					t.Fatal(e)
				}
				return p
			}
			pa, pb := makeProvider(as), makeProvider(bs)
			defer pa.Close()
			defer pb.Close()
			req := func(device identity.DeviceIdentity, s identity.Signer, n byte) AcquireRequest {
				r := validACPRequest(s.KeyRef())
				r.Device = device
				r.Key.DeviceID = device.ID
				r.Key.DeviceGeneration = device.CredentialGeneration
				r.RequestID = RequestID{n}
				r.DeadlineUnix = acpTestNow + 20
				r.Intent.ExpiresAt = acpTestNow + 30
				return r
			}
			denied := func(p *HTTPProvider, r AcquireRequest) {
				t.Helper()
				if _, e := p.Acquire(ctx, r); !errors.Is(e, ErrPolicyDenied) {
					t.Fatal("expected signed policy denial", e)
				}
			}
			denied(pa, req(a, as, 1))
			denied(pb, req(b, bs, 2))
			status := call(commissionedAdminCommand{Op: "status"})
			if status.Op != "status" || len(status.Rows) != 2 {
				t.Fatal("independent inventory")
			}
			gr := commissionedAdminCommand{Op: "grant", Owner: a.ID, Service: route.Intent.ServiceIdentity, TTLSeconds: 60, ExpectedRevision: status.Revision}
			if role == "auditor" {
				if call(gr).Op != "rejected" || call(commissionedAdminCommand{Op: "revoke", Owner: b.ID, Service: route.Intent.ServiceIdentity, ExpectedRevision: status.Revision}).Op != "rejected" {
					t.Fatal("auditor mutation")
				}
				if v := call(commissionedAdminCommand{Op: "status"}); v.Revision != status.Revision || v.Rows[0].Phase != desktopPolicyEnrolled || v.Rows[1].Phase != desktopPolicyEnrolled {
					t.Fatal("auditor changed source state")
				}
				denied(pa, req(a, as, 3))
			} else {
				stale := gr
				stale.ExpectedRevision--
				if call(stale).Op != "rejected" {
					t.Fatal("stale revision allowed")
				}
				wrong := gr
				wrong.Service = "other.internal"
				if call(wrong).Op != "rejected" {
					t.Fatal("wrong service allowed")
				}
				if call(gr).Op != "grant_applied" {
					t.Fatal("grant rejected")
				}
				ar := req(a, as, 4)
				res, e := pa.Acquire(ctx, ar)
				if e != nil || len(res.ExactRouteGrant) == 0 {
					t.Fatal("actual ACP grant", e)
				}
				denied(pb, req(b, bs, 5))
				status = call(commissionedAdminCommand{Op: "status"})
				if call(commissionedAdminCommand{Op: "revoke", Owner: a.ID, Service: route.Intent.ServiceIdentity, ExpectedRevision: status.Revision}).Op != "revocation_pending" {
					t.Fatal("source revoke not fenced")
				}
				denied(pa, req(a, as, 6))
				denied(pb, req(b, bs, 7))
			}
			if call(commissionedAdminCommand{Op: "exit"}).Op != "bye" {
				t.Fatal("exit")
			}
			stdin.Close()
			if e = cmd.Wait(); e != nil {
				t.Fatal("source worker cleanup", e, stderr.String())
			}
		})
	}
}
