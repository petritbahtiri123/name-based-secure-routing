//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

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
	"golang.org/x/sys/unix"
	"io"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestCommissionedGatewaySourceProcess(t *testing.T) {
	for _, target := range []int{0, 1, 2, 3, 4} {
		t.Run([]string{"first", "second", "sequence-replay", "duplicate-field", "wrong-profile"}[target], func(t *testing.T) { runCommissionedGatewaySourceProcess(t, target, "") })
	}
}
func TestCommissionedLauncherFaults(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_GATEWAY_BINARY_TEST") == "" {
		t.Skip("requires explicitly pinned protected binaries")
	}
	for _, fault := range []string{"partial-gateway", "source-death"} {
		t.Run(fault, func(t *testing.T) { runCommissionedGatewaySourceProcess(t, 0, fault) })
	}
}
func TestCommissionedExternalLauncherFaults(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST") == "" {
		t.Skip("requires exact standalone package")
	}
	for _, fault := range []string{"external-partial", "external-source-death", "external-eof"} {
		t.Run(fault, func(t *testing.T) { runCommissionedGatewaySourceProcess(t, 0, fault) })
	}
}
func TestCommissionedLiveGatewaySourceProcess(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST") == "" {
		t.Skip("requires exact live source, gateway and pair binaries")
	}
	for _, target := range []int{0, 1} {
		t.Run([]string{"first", "second"}[target], func(t *testing.T) { runCommissionedGatewaySourceProcess(t, target, "", true) })
	}
}
func TestCommissionedIndependentLiveGatewaySourceProcess(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST") == "" || os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST") == "" {
		t.Skip("requires exact protected pair and independent worker")
	}
	for _, target := range []int{0, 1} {
		t.Run([]string{"first", "second"}[target], func(t *testing.T) { runCommissionedGatewaySourceProcess(t, target, "", true, true) })
	}
}
func TestCommissionedIndependentLiveGatewayFault(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST") == "" || os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST") == "" {
		t.Skip("requires exact protected pair and independent worker")
	}
	runCommissionedGatewaySourceProcess(t, 0, "external-independent-death", true, true)
}
func TestCommissionedHeldLiveGatewaySourceProcess(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST") == "" || os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST") == "" {
		t.Skip("requires exact pinned independent worker and pair")
	}
	runCommissionedGatewaySourceProcess(t, 0, "", true, true, true)
}
func runCommissionedGatewaySourceProcess(t *testing.T, target int, fault string, live ...bool) {
	liveMode := len(live) >= 1 && live[0]
	independent := len(live) >= 2 && live[1]
	held := len(live) >= 3 && live[2]
	cold := len(live) == 4 && live[3]
	// Three race-instrumented subprocesses also wait for their race-runtime exit delay.
	duration := 65 * time.Second
	if liveMode {
		duration = 100 * time.Second
		if cold {
			duration = 160 * time.Second
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), duration)
	defer cancel()
	root := idempotencyTestRoot(t)
	sourceRoot, gatewayRoot := filepath.Join(root, "source"), filepath.Join(root, "gateway")
	holderRoot := filepath.Join(root, "holder")
	for _, dir := range []string{sourceRoot, gatewayRoot} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	protected := os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") == "1"
	gwBinary := os.Getenv("NBSR_COMMISSIONED_GATEWAY_BINARY_TEST")
	if gwBinary != "" && target >= 2 {
		t.Skip("external gateway positive proof only")
	}
	var pair commissionedPairController
	var localPair *commissionedPairLauncher
	var pairPins commissionedPairPins
	binary := os.Getenv("NBSR_COMMISSIONED_SOURCE_BINARY_TEST")
	if binary != "" && (!protected || !filepath.IsAbs(binary)) {
		t.Fatal("binary proof requires explicit protected mode")
	}
	if binary != "" {
		raw, err := os.ReadFile(binary)
		sum := sha256.Sum256(raw)
		if err != nil || hex.EncodeToString(sum[:]) != os.Getenv("NBSR_COMMISSIONED_SOURCE_BINARY_SHA256") {
			t.Fatal("binary digest pin mismatch")
		}
	}

	gpub, gkey, e := ed25519.GenerateKey(rand.Reader)
	gatewayKeyPath := filepath.Join(gatewayRoot, "gateway-receipt.key")
	if gwBinary != "" {
		if !protected || binary == "" || !filepath.IsAbs(gwBinary) {
			t.Fatal("actual process proof requires both pinned protected binaries")
		}
		sourceDigest, err := hex.DecodeString(os.Getenv("NBSR_COMMISSIONED_SOURCE_BINARY_SHA256"))
		gatewayDigest, err2 := hex.DecodeString(os.Getenv("NBSR_COMMISSIONED_GATEWAY_BINARY_SHA256"))
		if err != nil || err2 != nil || len(sourceDigest) != 32 || len(gatewayDigest) != 32 {
			t.Fatal("invalid role pins")
		}
		cfg := commissionedPairProvision{Source: commissionedPinnedWorker{Path: binary, SHA256: [32]byte(sourceDigest)}, Gateway: commissionedPinnedWorker{Path: gwBinary, SHA256: [32]byte(gatewayDigest)}, SourceRoot: sourceRoot, GatewayRoot: gatewayRoot, Role: "admin"}
		if independent {
			d, e := hex.DecodeString(os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_SHA256"))
			if e != nil || len(d) != 32 {
				t.Fatal("missing independent binary pin")
			}
			dir := filepath.Join(root, "independent")
			if e := os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			cfg.Independent = &commissionedPairIndependent{Worker: commissionedPinnedWorker{Path: os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST"), SHA256: [32]byte(d)}, Root: dir}
			if held {
				if e := os.Mkdir(holderRoot, 0700); e != nil {
					t.Fatal(e)
				}
				cfg.Independent.HolderRoot = holderRoot
			}
		}
		if external := os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST"); external != "" && (fault == "" || strings.HasPrefix(fault, "external-")) {
			pair, pairPins, err = startCommissionedExternalPair(ctx, external, os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_SHA256"), cfg)
		} else {
			localPair, err = newCommissionedPairLauncher(ctx, cfg.Source, cfg.Gateway, sourceRoot, gatewayRoot, "admin")
			if err == nil {
				pair = localPair
				err = localPair.Provision()
				pairPins = commissionedPairPins{Source: localPair.sourcePins, Gateway: localPair.gatewayPins}
			}
		}
		if err != nil {
			if pair != nil {
				pair.Abort()
			}
			t.Fatal("protected pair provision", err)
		}
		defer pair.Abort()
		clear(gkey)
		gpub, gkey = ed25519.PublicKey(pairPins.Gateway.Receipt[:]), nil
	} else if protected {
		clear(gkey)
		pin, err := NewDesktopLabProtectedKey(gatewayKeyPath)
		if err != nil {
			t.Fatal("gateway credential provision", err)
		}
		gpub, gkey = ed25519.PublicKey(pin[:]), nil
	}
	if e != nil {
		t.Fatal(e)
	}
	defer clear(gkey)
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	now := clock()
	var signers [2]identity.Signer
	var reqs [2]AcquireRequest
	var ids [2][32]byte
	var boot commissionedWorkerBootstrap
	for i := range signers {
		signers[i], boot.Public[i], _ = mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, byte(0x81+i), 4)
		req := validACPRequest(signers[i].KeyRef())
		req.Device.ID = bytes32ForSeed(byte(0x81 + i))
		req.Device.CredentialGeneration = req.Device.SigningKey.Generation
		req.Device.CredentialNotBefore, req.Device.CredentialExpiresAt = now-60, now+600
		req.Key.DeviceID, req.Key.DeviceGeneration = req.Device.ID, req.Device.CredentialGeneration
		req.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
		req.Intent.TargetEdges = []string{"edge-b"}
		req.Key.TargetEdgeSetDigest = targetEdgeSetDigest(req.Intent.TargetEdges)
		req.Intent.ExpiresAt, req.DeadlineUnix = now+90, now+30
		if _, e = rand.Read(req.Intent.RouteID[:]); e != nil {
			t.Fatal(e)
		}
		if _, e = rand.Read(req.Intent.LeaseID[:]); e != nil {
			t.Fatal(e)
		}
		req.Workload.CredentialExpiresAt, req.Workload.PolicyExpiresAt = now+600, now+600
		reqs[i], ids[i], boot.Devices[i] = req, req.Device.ID, req.Device
	}
	boot.Route = cloneACPRequest(reqs[0])
	boot.Route.Device = identity.DeviceIdentity{}
	boot.Route.Key.DeviceID, boot.Route.Key.DeviceGeneration = [32]byte{}, 0
	boot.Gateway = [32]byte(gpub)
	boot.GatewayDir = filepath.Join(gatewayRoot, "authority-v3")
	profile := wirepeer.RoadmapAuthorityV3CommissionedProfileName
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	if protected {
		var pins commissionedSourcePins
		if pair != nil {
			pins = pairPins.Source
		} else if binary != "" {
			provision := exec.CommandContext(ctx, binary, "provision", profile)
			provision.Dir = sourceRoot
			provision.Env = []string{}
			out, err := provision.Output()
			if err != nil || json.Unmarshal(out, &pins) != nil {
				t.Fatal("actual binary credential provision", err)
			}
		} else {
			pins = provisionSourcePinsChild(t, ctx, exe, sourceRoot)
		}
		boot.SourcePins = &pins
	}
	var ready commissionedWorkerReady
	var admin func(commissionedAdminCommand) (commissionedAdminReply, error)
	var gateway func(commissionedGatewayCommand) (commissionedGatewayReply, error)
	var ge *json.Encoder
	var gd *json.Decoder
	var gs uint64
	var cmd *exec.Cmd
	var adminIn io.WriteCloser
	var gatewayRead, gatewayWrite *os.File
	var stderr bytes.Buffer
	if liveMode {
		base, ok := pair.(*commissionedExternalPair)
		if !ok {
			t.Fatal("live test requires actual standalone pair")
		}
		livePair := newExternalLivePair(t, base, signers[:])
		livePair.independent = independent
		livePair.held = held
		livePair.auditClockTick = fault == "external-independent-death"
		pair = livePair
		defer livePair.Abort()
	}
	if pair != nil {
		r, err := pair.StartSource(commissionedSourceBootstrap{Route: boot.Route, Devices: boot.Devices[:], Public: boot.Public[:], Gateway: boot.Gateway, GatewayDir: boot.GatewayDir, SourcePins: *boot.SourcePins, RouteKID: []byte("nbsr-roadmap-test-route")})
		if err != nil {
			t.Fatal("launcher source start", err)
		}
		ready = commissionedWorkerReady(r)
		if independent {
			for _, name := range []string{commissionedSourceKeyNames[2], commissionedSourceKeyNames[3]} {
				if _, e := os.Lstat(filepath.Join(sourceRoot, "keys", name)); !os.IsNotExist(e) {
					t.Fatal("local retention private key found")
				}
			}
			lp := pair.(*commissionedExternalLivePair)
			children, e := lp.faultChildren(false)
			if e != nil {
				t.Fatal("independent worker identity", e)
			}
			found := false
			for _, c := range children {
				if c.role == "independent" {
					found = true
				}
				unix.Close(c.fd)
			}
			if !found {
				t.Fatal("independent worker not running")
			}
		}
		admin = pair.Admin
	} else {
		cmd = exec.CommandContext(ctx, exe, "-test.run=^TestCommissionedSourceWorker$", "-test.timeout=54s")
		if binary != "" {
			cmd = exec.CommandContext(ctx, binary, "serve", profile, "admin")
		}
		cmd.Dir = sourceRoot
		for _, k := range []string{"TEMP", "TMP", "TMPDIR"} {
			if v, ok := os.LookupEnv(k); ok {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
		}
		cmd.Env = append(cmd.Env, "NBSR_COMMISSIONED_SOURCE_TEST_PROFILE="+profile, "NBSR_COMMISSIONED_SOURCE_TEST_ROLE=admin", "NBSR_COMMISSIONED_SOURCE_TEST_JOIN=1")
		if protected {
			cmd.Env = append(cmd.Env, "NBSR_COMMISSIONED_SOURCE_TEST_PROTECTED=1")
		}
		adminIn, e = cmd.StdinPipe()
		if e != nil {
			t.Fatal(e)
		}
		adminOut, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		var gatewayIn, gatewayOut *os.File
		gatewayIn, gatewayWrite, e = os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		gatewayRead, gatewayOut, e = os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		defer gatewayWrite.Close()
		defer gatewayRead.Close()
		cmd.ExtraFiles = []*os.File{gatewayIn, gatewayOut}

		cmd.Stderr = &stderr
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		gatewayIn.Close()
		gatewayOut.Close()
		defer func() {
			if cmd.ProcessState == nil {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			}
		}()
		if cmd.Process.Pid == os.Getpid() {
			t.Fatal("source not separate")
		}
		var bootstrap any = boot
		if binary != "" {
			bootstrap = commissionedSourceBootstrap{Route: boot.Route, Devices: boot.Devices[:], Public: boot.Public[:], Gateway: boot.Gateway, GatewayDir: boot.GatewayDir, SourcePins: *boot.SourcePins, RouteKID: []byte("nbsr-roadmap-test-route")}
		}
		if e = json.NewEncoder(adminIn).Encode(bootstrap); e != nil {
			t.Fatal(e)
		}
		ad := json.NewDecoder(adminOut)
		ge = json.NewEncoder(gatewayWrite)
		gd = json.NewDecoder(gatewayRead)

		if e = ad.Decode(&ready); e != nil || ready.Op != "source_ready" || ready.Profile != profile || ready.SourceConfig.SourcePin == ([32]byte{}) || ready.Issuer == ([32]byte{}) {
			t.Fatal("joined worker ready", e, stderr.String())
		}
		if protected {
			cert, err := x509.ParseCertificate(ready.TLS)
			if err != nil {
				t.Fatal("protected certificate", err)
			}
			tlsPin, ok := cert.PublicKey.(ed25519.PublicKey)
			pins := *boot.SourcePins
			if !ok || !bytes.Equal(tlsPin, pins[6][:]) || ready.SourceConfig.SourcePin != pins[0] || ready.Issuer != pins[1] || ready.SourceConfig.AnchorPin != pins[2] || ready.SourceConfig.ClockPin != pins[3] || ready.ResultKey != pins[4] {
				t.Fatal("source public identity changed after provisioner exited")
			}
		}
		var as uint64
		admin = func(c commissionedAdminCommand) (commissionedAdminReply, error) {
			as++
			c.Profile = profile
			c.Seq = as
			var r commissionedAdminReply
			if e := json.NewEncoder(adminIn).Encode(c); e != nil {
				return r, e
			}
			e := ad.Decode(&r)
			if e != nil || r.Seq != as || r.Profile != profile {
				return r, ErrBindingMismatch
			}
			return r, nil
		}
		gateway = func(c commissionedGatewayCommand) (commissionedGatewayReply, error) {
			gs++
			c.ProfileName = profile
			c.Seq = gs
			var r commissionedGatewayReply
			if e := ge.Encode(c); e != nil {
				return r, e
			}
			if e := gd.Decode(&r); e != nil || r.Seq != gs || r.ProfileName != profile {
				return r, ErrBindingMismatch
			}
			return r, nil
		}
	}
	if target >= 2 {
		switch target {
		case 2:
			// A valid sequence followed by the same sequence cannot be replayed.
			if r, e := gateway(commissionedGatewayCommand{Op: "status"}); e != nil || r.Op != "rejected" {
				t.Fatal("setup gateway sequence", e)
			}
			if e = ge.Encode(commissionedGatewayCommand{Op: "exit", ProfileName: profile, Seq: gs}); e != nil {
				t.Fatal(e)
			}
		case 3:
			if _, e = io.WriteString(gatewayWrite, `{"Op":"exit","Op":"grant"}`+"\n"); e != nil {
				t.Fatal(e)
			}
		case 4:
			if e = ge.Encode(commissionedGatewayCommand{Op: "exit", ProfileName: "legacy", Seq: 1}); e != nil {
				t.Fatal(e)
			}
		}
		var denied commissionedGatewayReply
		if e = gd.Decode(&denied); e != io.EOF {
			t.Fatal("malformed gateway pipe remained live", e)
		}
		gatewayWrite.Close()
		if r, e := admin(commissionedAdminCommand{Op: "exit"}); e != nil || r.Op != "bye" {
			t.Fatal("admin cleanup after gateway fence", e)
		}
		adminIn.Close()
		if e = cmd.Wait(); e == nil {
			t.Fatal("invalid gateway process exit not rejected")
		}
		return
	}
	// Separate gateway channel can never reach the admin mutation dispatcher.
	if gwBinary == "" {
		if r, e := gateway(commissionedGatewayCommand{Op: "grant", Owner: ids[target]}); e != nil || r.Op != "rejected" {
			t.Fatal("gateway gained admin command", e)
		}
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
	issuers, e := NewStaticIssuerResolver([]IssuerRecord{{KID: ready.ResultKID, PublicKey: ready.ResultKey, Purpose: purpose, Profile: boot.Route.Key.Profile, SourceOperator: boot.Route.Key.SourceOperator, Generation: 1, NotBefore: now - 1, ExpiresAt: now + 600}})
	if e != nil {
		t.Fatal(e)
	}
	var providers [2]*HTTPProvider
	for i := range providers {
		providers[i], e = NewHTTPProvider(HTTPProviderConfig{Endpoint: ready.Endpoint, TLSConfig: &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0], MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, SourceOperator: boot.Route.Key.SourceOperator, Profile: boot.Route.Key.Profile, Signer: signers[i], ResultIssuers: issuers, RequestIDs: fixedRequestIDSource{value: RequestID{1}}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock})
		if e != nil {
			t.Fatal(e)
		}
		defer providers[i].Close()
	}
	index := func(id [32]byte) int {
		for i, v := range ids {
			if id == v {
				return i
			}
		}
		return -1
	}
	fresh := func(i int, expires uint64) (AcquireRequest, error) {
		r := cloneACPRequest(reqs[i])
		r.Intent.ExpiresAt = expires
		r.DeadlineUnix = clock() + 30
		_, e := rand.Read(r.RequestID[:])
		return r, e
	}
	mutate := func(op string, id [32]byte, ttl uint64, want string) error {
		st, e := admin(commissionedAdminCommand{Op: "status"})
		if e != nil || st.Op != "status" {
			return ErrBindingMismatch
		}
		r, e := admin(commissionedAdminCommand{Op: op, Owner: id, Service: boot.Route.Intent.ServiceIdentity, ExpectedRevision: st.Revision, TTLSeconds: ttl})
		if e != nil || r.Op != want {
			return ErrBindingMismatch
		}
		return nil
	}
	var transient [2][]byte
	var lastRenew [2]RenewRequest
	issue := func(c context.Context, id, proof [32]byte) ([]byte, error) {
		i := index(id)
		if i < 0 {
			return nil, ErrBindingMismatch
		}
		reqs[i].Key.ProofThumbprint = sha256.Sum256(proof[:])
		r, e := fresh(i, clock()+20)
		if e != nil {
			return nil, e
		}
		if _, e = providers[i].Acquire(c, r); !errors.Is(e, ErrPolicyDenied) {
			return nil, ErrBindingMismatch
		}
		if e = mutate("grant", id, 180, "grant_applied"); e != nil {
			return nil, e
		}
		r, e = fresh(i, clock()+20)
		if e != nil {
			return nil, e
		}
		out, e := providers[i].Acquire(c, r)
		if e != nil {
			return nil, e
		}
		transient[i] = bytes.Clone(out.ExactRouteGrant)
		return out.ExactRouteGrant, nil
	}
	var p wirepeer.RoadmapAuthorityV3Profile
	h := wirepeer.RoadmapAuthorityV3JoinHooks{Config: ready.SourceConfig, Policy: [32]byte(boot.Route.Key.PolicyHash), GatewayPin: [32]byte(gpub), OpenGateway: func() (ed25519.PrivateKey, error) {
		if protected {
			return OpenDesktopLabProtectedKey(gatewayKeyPath, [32]byte(gpub))
		}
		return bytes.Clone(gkey), nil
	}}
	h.Commission = func(c context.Context, v wirepeer.RoadmapAuthorityV3Profile) (wirepeer.RoadmapAuthorityV3Commission, wirepeer.RoadmapACPRetentionFloorV2, error) {
		var z wirepeer.RoadmapAuthorityV3Commission
		var f wirepeer.RoadmapACPRetentionFloorV2
		bad := v
		bad.Gateway[0] ^= 1
		if r, e := gateway(commissionedGatewayCommand{Op: "commission", Profile: &bad}); e != nil || r.Op != "rejected" {
			return z, f, ErrBindingMismatch
		}
		r, e := gateway(commissionedGatewayCommand{Op: "commission", Profile: &v})
		if e != nil || r.Op != "commissioned" || r.Roster == nil || r.Floor == nil {
			return z, f, ErrBindingMismatch
		}
		p = v
		return *r.Roster, *r.Floor, nil
	}
	h.Initial = func(context.Context, wirepeer.RoadmapAuthorityV3Profile, []wirepeer.RoadmapAuthorityV3Row) ([]wirepeer.RoadmapAuthorityV3Initial, wirepeer.RoadmapACPRetentionFloorV2, error) {
		return nil, wirepeer.RoadmapACPRetentionFloorV2{}, ErrBindingMismatch
	}
	h.HardDeadline = func(c context.Context, id [32]byte) (uint64, error) {
		r, e := gateway(commissionedGatewayCommand{Op: "deadline", Owner: id})
		if e != nil || r.Op != "deadline" || r.Deadline == 0 {
			return 0, ErrBindingMismatch
		}
		return r.Deadline, nil
	}
	h.FirstGrant = func(c context.Context, dir string, v wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, row wirepeer.RoadmapAuthorityV3Row, issuedAt int64) (wirepeer.RoadmapAuthorityV3FirstGrant, wirepeer.RoadmapACPRetentionFloorV2, error) {
		var z wirepeer.RoadmapAuthorityV3FirstGrant
		var f wirepeer.RoadmapACPRetentionFloorV2
		i := index(row.Owner)
		if i < 0 || dir != boot.GatewayDir || v != p {
			return z, f, ErrBindingMismatch
		}
		badWire := bytes.Clone(transient[i])
		badWire[len(badWire)-1] ^= 1
		if r, e := gateway(commissionedGatewayCommand{Op: "first", Pin: pin, Row: &row, Wire: badWire}); e != nil || r.Op != "rejected" {
			return z, f, ErrBindingMismatch
		}
		r, e := gateway(commissionedGatewayCommand{Op: "first", Pin: pin, Row: &row, Wire: transient[i]})
		if e != nil || r.Op != "first" || r.First == nil || r.Floor == nil || r.First.Body.IssuedAt != issuedAt {
			return z, f, ErrBindingMismatch
		}
		clear(transient[i])
		transient[i] = nil
		return *r.First, *r.Floor, nil
	}
	h.Issue = func(c context.Context, id, prior [32]byte, generation, expires uint64) ([]byte, error) {
		i := index(id)
		if i < 0 || generation != 1 {
			return nil, ErrBindingMismatch
		}
		r, e := fresh(i, expires)
		if e != nil {
			return nil, e
		}
		lastRenew[i] = RenewRequest{AcquireRequest: r, PreviousGrant: RouteGrantDigest(prior)}
		out, e := providers[i].Renew(c, lastRenew[i])
		if e != nil {
			return nil, e
		}
		transient[i] = bytes.Clone(out.ExactRouteGrant)
		return out.ExactRouteGrant, nil
	}
	h.Confirm = func(c context.Context, dir string, v wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, a wirepeer.RoadmapAuthorityV3Applied, d wirepeer.RoadmapAuthorityV3Decision) (wirepeer.RoadmapAuthorityV3Outcome, wirepeer.RoadmapACPRetentionFloorV2, error) {
		var z wirepeer.RoadmapAuthorityV3Outcome
		var f wirepeer.RoadmapACPRetentionFloorV2
		i := index(d.Owner)
		if i < 0 || dir != boot.GatewayDir || v != p {
			return z, f, ErrBindingMismatch
		}
		bad := pin
		bad[0] ^= 1
		if r, e := gateway(commissionedGatewayCommand{Op: "confirm", Pin: bad, Applied: &a, Decision: &d, Wire: transient[i]}); e != nil || r.Op != "rejected" {
			return z, f, ErrBindingMismatch
		}
		r, e := gateway(commissionedGatewayCommand{Op: "confirm", Pin: pin, Applied: &a, Decision: &d, Wire: transient[i]})
		if e != nil || r.Op != "confirmed" || r.Outcome == nil || r.Floor == nil {
			return z, f, ErrBindingMismatch
		}
		if second, e := gateway(commissionedGatewayCommand{Op: "confirm", Pin: pin, Applied: &a, Decision: &d, Wire: transient[i]}); e != nil || second.Op != "rejected" {
			return z, f, ErrBindingMismatch
		}
		clear(transient[i])
		transient[i] = nil
		return *r.Outcome, *r.Floor, nil
	}
	before := func(c context.Context, id, digest [32]byte) error {
		i := index(id)
		if i != target {
			return ErrBindingMismatch
		}
		if e := mutate("revoke", id, 0, "revocation_pending"); e != nil {
			return e
		}
		r, e := fresh(i, clock()+20)
		if e != nil {
			return e
		}
		if _, e = providers[i].Acquire(c, r); !errors.Is(e, ErrPolicyDenied) {
			return ErrBindingMismatch
		}
		old, e := providers[i].Renew(c, lastRenew[i])
		if e != nil || sha256.Sum256(old.ExactRouteGrant) != digest {
			return ErrBindingMismatch
		}
		return nil
	}
	h.Terminal = func(c context.Context, dir string, v wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, a wirepeer.RoadmapAuthorityV3Terminal, id, digest [32]byte) error {
		if dir != boot.GatewayDir || v != p || index(id) != target {
			return ErrBindingMismatch
		}
		wrong := a
		wrong.Signature[0] ^= 1
		if r, e := gateway(commissionedGatewayCommand{Op: "terminal", Pin: pin, Terminal: &wrong, Owner: id, Digest: digest}); e != nil || r.Op != "rejected" {
			return ErrBindingMismatch
		}
		r, e := gateway(commissionedGatewayCommand{Op: "terminal", Pin: pin, Terminal: &a, Owner: id, Digest: digest})
		if e != nil || r.Op != "terminal" {
			return ErrBindingMismatch
		}
		if repeated, e := gateway(commissionedGatewayCommand{Op: "terminal", Pin: pin, Terminal: &a, Owner: id, Digest: digest}); e != nil || repeated.Op != "rejected" {
			return ErrBindingMismatch
		}
		return nil
	}
	if pair != nil {
		hooks := commissionedPairProcessHooks(pair)
		expectedFault := errors.New("isolated launcher failure observed")
		faultObserved := false
		observeFault := func() error {
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case <-localPair.ctx.Done():
			case <-timer.C:
				return errors.New("role loss did not cancel pair")
			}
			if localPair.source == nil || localPair.gateway == nil {
				return errors.New("both role processes were not started")
			}
			for _, child := range []*commissionedRoleChild{localPair.source, localPair.gateway} {
				select {
				case <-child.done:
				case <-timer.C:
					return errors.New("owned role did not exit")
				}
			}
			if _, e := pair.Gateway(commissionedGatewaySupervisorCommand{Op: "head", Owner: ids[0]}, "head"); e == nil {
				return errors.New("gateway still accepted control after failure")
			}
			if _, e := pair.Admin(commissionedAdminCommand{Op: "status"}); e == nil {
				return errors.New("source admin still accepted control after failure")
			}
			faultObserved = true
			return expectedFault
		}
		if fault == "partial-gateway" {
			launch := hooks.Launch
			hooks.Launch = func(c context.Context, p wirepeer.RoadmapAuthorityV3Profile, r wirepeer.RoadmapCommissionedRouteScope, _ netip.AddrPort, ids []string) (netip.AddrPort, []byte, error) {
				_, _, e := launch(c, p, r, netip.MustParseAddrPort("192.0.2.1:4433"), ids)
				if e == nil {
					return netip.AddrPort{}, nil, errors.New("invalid gateway origin accepted")
				}
				return netip.AddrPort{}, nil, observeFault()
			}
		} else if fault == "source-death" {
			hooks.Renew = func(_ [32]byte, _ wirepeer.RoadmapCommissionedSignedRenewal, _ []byte) (wirepeer.RoadmapAuthorityV3Outcome, error) {
				if !faultObserved {
					if e := localPair.source.cmd.Process.Kill(); e != nil {
						return wirepeer.RoadmapAuthorityV3Outcome{}, e
					}
					return wirepeer.RoadmapAuthorityV3Outcome{}, observeFault()
				}
				return wirepeer.RoadmapAuthorityV3Outcome{}, expectedFault
			}
		}
		var externalChildren []commissionedFaultChild
		externalPair, _ := pair.(*commissionedExternalPair)
		if livePair, ok := pair.(*commissionedExternalLivePair); ok {
			externalPair = livePair.commissionedExternalPair
		}
		observeExternal := func() error {
			children := externalChildren
			externalChildren = nil
			if e := externalPair.observeFault(children); e != nil {
				t.Log("observe owned fault:", e)
				return e
			}
			if _, e := pair.Admin(commissionedAdminCommand{Op: "status"}); e == nil {
				t.Log("post-fault admin accepted")
				return ErrBindingMismatch
			}
			if _, e := pair.Gateway(commissionedGatewaySupervisorCommand{Op: "head", Owner: ids[0]}, "head"); e == nil {
				t.Log("post-fault gateway accepted")
				return ErrBindingMismatch
			}
			u, e := url.Parse(ready.Endpoint)
			if e != nil {
				return e
			}
			conn, e := net.DialTimeout("tcp", u.Host, 500*time.Millisecond)
			if e == nil {
				conn.Close()
				t.Log("post-fault source listener accepted")
				return ErrBindingMismatch
			}
			faultObserved = true
			return expectedFault
		}
		defer func() {
			for _, c := range externalChildren {
				unix.Close(c.fd)
			}
		}()
		if fault == "external-partial" {
			launch := hooks.Launch
			hooks.Launch = func(c context.Context, p wirepeer.RoadmapAuthorityV3Profile, r wirepeer.RoadmapCommissionedRouteScope, _ netip.AddrPort, trace []string) (netip.AddrPort, []byte, error) {
				var e error
				externalChildren, e = externalPair.faultChildren(false)
				if e != nil {
					return netip.AddrPort{}, nil, e
				}
				if _, _, e = launch(c, p, r, netip.MustParseAddrPort("192.0.2.1:4433"), trace); e == nil {
					return netip.AddrPort{}, nil, ErrBindingMismatch
				}
				return netip.AddrPort{}, nil, observeExternal()
			}
		} else if fault == "external-source-death" || fault == "external-eof" || fault == "external-independent-death" {
			hooks.Renew = func(_ [32]byte, _ wirepeer.RoadmapCommissionedSignedRenewal, _ []byte) (wirepeer.RoadmapAuthorityV3Outcome, error) {
				if faultObserved {
					return wirepeer.RoadmapAuthorityV3Outcome{}, expectedFault
				}
				var e error
				externalChildren, e = externalPair.faultChildren(true)
				if e != nil {
					t.Log("fault child ownership:", e)
					return wirepeer.RoadmapAuthorityV3Outcome{}, e
				}
				if fault == "external-independent-death" {
					if len(externalChildren) != 3 {
						t.Log("fault owned role count:", len(externalChildren))
						return wirepeer.RoadmapAuthorityV3Outcome{}, ErrBindingMismatch
					}
				}
				if fault == "external-eof" {
					e = externalPair.child.in.Close()
				} else {
					for _, owned := range externalChildren {
						if owned.role == "source" && fault == "external-source-death" || owned.role == "independent" && fault == "external-independent-death" {
							e = unix.PidfdSendSignal(owned.fd, unix.SIGKILL, nil, 0)
							break
						}
					}
				}
				if e != nil {
					return wirepeer.RoadmapAuthorityV3Outcome{}, e
				}
				return wirepeer.RoadmapAuthorityV3Outcome{}, observeExternal()
			}
		}
		e = wirepeer.RoadmapCommissionedGatewayProcessLab(ctx, root, ready.Issuer, ids[:], target, issue, before, h, hooks)
		if fault != "" {
			if !faultObserved || !errors.Is(e, expectedFault) {
				t.Fatal("launcher failure proof", e)
			}
			pair.Abort()
			if fault == "external-partial" {
				t.Log("invalid gateway launch rejected; owned source and supervisor exited; further control denied")
			} else {
				t.Log("owned source and gateway exited; further control denied; no selective-revocation claim")
			}
			return
		}
		if e != nil {
			t.Fatal("real independent source and gateway binaries", e)
		}
	} else if e = wirepeer.RoadmapAuthorityV3Joined(ctx, gatewayRoot, ready.Issuer, ids[:], target, issue, before, h); e != nil {
		t.Fatal("real process-separated source and QUIC", e)
	}
	st, e := admin(commissionedAdminCommand{Op: "status"})
	if e != nil || st.Op != "status" || len(st.Rows) != 2 {
		t.Fatal("terminal status", e)
	}
	for _, row := range st.Rows {
		if row.Owner == ids[target] && row.Phase != desktopPolicyRevoked || row.Owner == ids[1-target] && row.Phase != desktopPolicyIssued {
			t.Fatal("selective source final state")
		}
	}
	if pair != nil {
		var children []commissionedFaultChild
		if independent {
			children, e = pair.(*commissionedExternalLivePair).faultChildren(true)
			if e != nil || len(children) != 3 {
				t.Fatal("exact three distinct child role identities", e)
			}
			defer func() {
				for _, c := range children {
					unix.Close(c.fd)
				}
			}()
		}
		if e = pair.Close(); e != nil {
			t.Fatal("launcher normal cleanup", e)
		}
		if independent {
			for _, child := range children {
				poll := []unix.PollFd{{Fd: int32(child.fd), Events: unix.POLLIN}}
				if n, e := unix.Poll(poll, 0); e != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
					t.Fatal("owned child not exited", child.role, e)
				}
			}
			t.Log("exact independent source, gateway and retention worker all exited")
			if held {
				lp := pair.(*commissionedExternalLivePair)
				cfg, e := commissionedIndependentRetentionConfig(boot.Route, pairPins.Source)
				if e != nil {
					t.Fatal(e)
				}
				holder, e := newRetentionPairHolder(holderRoot, cfg, sourceRoot, gatewayRoot, filepath.Join(root, "independent"))
				if e != nil {
					t.Fatal(e)
				}
				retained, e := holder.load(ctx, lp.holderPin)
				if e != nil || retained.Record.Body.SourceRevision < st.Revision {
					t.Fatal("trusted held close checkpoint", e)
				}
				t.Log("exact trusted close pin verifies externally held latest signed pair")
				if cold {
					coldRecoveryProof(t, ctx, sourceRoot, filepath.Join(root, "independent"), commissionedSourceBootstrap{Route: boot.Route, Devices: boot.Devices[:], Public: boot.Public[:], Gateway: boot.Gateway, GatewayDir: boot.GatewayDir, SourcePins: *boot.SourcePins, RouteKID: []byte("nbsr-roadmap-test-route")}, holder, lp.holderPin, signers[:], reqs[:], lastRenew[:])
				}
			}
		}
	} else {
		if r, e := gateway(commissionedGatewayCommand{Op: "exit"}); e != nil || r.Op != "bye" {
			t.Fatal("gateway pipe cleanup", e)
		}
		gatewayWrite.Close()
		if r, e := admin(commissionedAdminCommand{Op: "exit"}); e != nil || r.Op != "bye" {
			t.Fatal("admin pipe cleanup", e)
		}
		adminIn.Close()
		if e = cmd.Wait(); e != nil {
			t.Fatal("source worker cleanup", e, stderr.String())
		}
	}
	t.Log("distinct source child; signed real ACP, gateway-only pipe, same original sibling QUIC stream and selective terminal CAS")
	if liveMode {
		assertCommissionedConsumedPairRejected(t, sourceRoot, gatewayRoot)
	}

}

// The current package is intentionally single-use: a consumed root is not a
// recovery authority. A genuine previous session must not be re-provisioned.
func assertCommissionedConsumedPairRejected(t *testing.T, sourceRoot, gatewayRoot string) {
	t.Helper()
	digest := func(root string) map[string]string {
		result := map[string]string{}
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			rel, e := filepath.Rel(root, path)
			if e != nil {
				return e
			}
			info, e := d.Info()
			if e != nil {
				return e
			}
			if d.IsDir() {
				result[rel] = info.Mode().String()
				return nil
			}
			if !info.Mode().IsRegular() {
				return ErrStoragePathRejected
			}
			data, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			hash := sha256.Sum256(data)
			clear(data)
			result[rel] = info.Mode().String() + ":" + hex.EncodeToString(hash[:])
			return nil
		})
		if err != nil {
			t.Fatal("consumed role private inventory unavailable", err)
		}
		return result
	}
	beforeSource, beforeGateway := digest(sourceRoot), digest(gatewayRoot)
	if len(beforeSource) < 3 || len(beforeGateway) < 3 {
		t.Fatal("expected genuinely consumed protected role roots")
	}
	worker := func(role string) commissionedPinnedWorker {
		tag := strings.ToUpper(role)
		raw, e := hex.DecodeString(os.Getenv("NBSR_COMMISSIONED_" + tag + "_BINARY_SHA256"))
		if e != nil || len(raw) != 32 {
			t.Fatal("invalid exact restart worker pin")
		}
		return commissionedPinnedWorker{Path: os.Getenv("NBSR_COMMISSIONED_" + tag + "_BINARY_TEST"), SHA256: [32]byte(raw)}
	}
	cfg := commissionedPairProvision{Source: worker("source"), Gateway: worker("gateway"), SourceRoot: sourceRoot, GatewayRoot: gatewayRoot, Role: "admin"}
	body, e := json.Marshal(cfg)
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(commissionedPairFrame{Profile: wirepeer.RoadmapAuthorityV3CommissionedProfileName, Seq: 1, Op: "provision", Body: body})
	if e != nil {
		t.Fatal(e)
	}
	raw = append(raw, '\n')
	bin, e := openCommissionedPinnedWorker(worker("pair"), "pair")
	if e != nil {
		t.Fatal(e)
	}
	defer bin.Close()
	in, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer commissionedCloseFiles(in, w)
	r, out, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer commissionedCloseFiles(r, out)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", "serve", wirepeer.RoadmapAuthorityV3CommissionedProfileName)
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{bin}
	cmd.Stdin, cmd.Stdout = in, out
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	in.Close()
	out.Close()
	if _, e = w.Write(raw); e != nil {
		_ = cmd.Wait()
		t.Fatal(e)
	}
	w.Close()
	// A bounded private reply; no ready response is acceptable.
	got, e := io.ReadAll(io.LimitReader(r, commissionedSourceBootstrapMax))
	waitErr := cmd.Wait()
	var status *exec.ExitError
	if e != nil || ctx.Err() != nil || !errors.As(waitErr, &status) || status.ExitCode() != 1 ||
		len(got) != 0 || strings.TrimSpace(stderr.String()) != "commissioned pair lab rejected" {
		t.Fatal("consumed root did not explicitly reject before ready")
	}
	if !maps.Equal(beforeSource, digest(sourceRoot)) || !maps.Equal(beforeGateway, digest(gatewayRoot)) {
		t.Fatal("rejected launch changed protected role state")
	}
	t.Log("actual packaged pair rejected consumed roots before ready and preserved both role trees byte-for-byte")
}
