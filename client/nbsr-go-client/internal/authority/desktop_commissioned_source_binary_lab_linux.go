//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Explicit, private, pre-enrolled laboratory bootstrap. A trusted local launcher
// supplies the already-verified roster and public pins; this is NOT enrollment.
type commissionedSourceBootstrap struct {
	Route      AcquireRequest
	Devices    []identity.DeviceIdentity
	Public     [][32]byte
	Gateway    [32]byte
	GatewayDir string
	SourcePins commissionedSourcePins
	RouteKID   []byte
}

type commissionedSourceReady struct {
	Op, Profile, Endpoint string
	TLS                   []byte
	ResultKey             [32]byte
	ResultKID             []byte
	Revision              AuthorityGeneration
	SourceConfig          wirepeer.RoadmapACPRetentionConfigV2
	Issuer                [32]byte
}

type commissionedLabEnrollmentDisabled struct{}

func (commissionedLabEnrollmentDisabled) AuthorizeInitialEnrollment(context.Context, *http.Request) (BootstrapAuthorization, error) {
	return BootstrapAuthorization{}, ErrBootstrapUnauthorized
}
func (commissionedLabEnrollmentDisabled) DecideInitialEnrollment(context.Context, BootstrapAuthorization, VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
	return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
}

type commissionedLabResultSigner struct {
	key     ed25519.PrivateKey
	kid     [32]byte
	purpose uint16
}

func (s commissionedLabResultSigner) KID() []byte     { return bytes.Clone(s.kid[:]) }
func (s commissionedLabResultSigner) Purpose() uint16 { return s.purpose }
func (s commissionedLabResultSigner) Sign(ctx context.Context, message []byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || len(s.key) != ed25519.PrivateKeySize {
		return nil, ErrInvalidAuthority
	}
	return ed25519.Sign(s.key, message), nil
}

const commissionedSourceBootstrapMax = 65536
const commissionedSourceLabDuration = 10 * time.Minute

func readCommissionedSourceBootstrap(in *bufio.Reader) (commissionedSourceBootstrap, error) {
	var cfg commissionedSourceBootstrap
	raw, err := in.ReadSlice('\n')
	if err != nil || len(raw) > commissionedSourceBootstrapMax || len(raw) < 2 {
		return cfg, ErrInvalidAuthority
	}
	raw = raw[:len(raw)-1]
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return cfg, ErrInvalidAuthority
	}
	canonical, err := json.Marshal(cfg)
	if err != nil || !bytes.Equal(raw, canonical) || len(cfg.Devices) == 0 || len(cfg.Devices) > desktopMultiPolicyCapacity || len(cfg.Devices) != len(cfg.Public) || len(cfg.RouteKID) == 0 || len(cfg.RouteKID) > 64 || cfg.Gateway == ([32]byte{}) || cfg.Route.Device != (identity.DeviceIdentity{}) || cfg.Route.Key.DeviceID != ([32]byte{}) || cfg.Route.Key.DeviceGeneration != 0 {
		return cfg, ErrInvalidAuthority
	}
	if !filepath.IsAbs(cfg.GatewayDir) || filepath.Clean(cfg.GatewayDir) != cfg.GatewayDir || filepath.Base(cfg.GatewayDir) != "authority-v3" {
		return cfg, ErrStoragePathRejected
	}
	seen := map[[32]byte]bool{cfg.Gateway: true}
	for _, pin := range cfg.SourcePins {
		if pin == ([32]byte{}) || seen[pin] {
			return cfg, ErrBindingMismatch
		}
		seen[pin] = true
	}
	ids := map[[32]byte]bool{}
	pubs := map[[32]byte]bool{}
	keyIDs := map[[32]byte]bool{}
	for i, dev := range cfg.Devices {
		if validateEnrollmentDeviceIdentity(dev) != nil || dev.SourceOperatorID != cfg.Route.Key.SourceOperator || dev.CredentialGeneration != dev.SigningKey.Generation || cfg.Public[i] == ([32]byte{}) || sha256.Sum256(cfg.Public[i][:]) != dev.SigningKey.Thumbprint || ids[dev.ID] || keyIDs[dev.SigningKey.ID] || pubs[cfg.Public[i]] || seen[cfg.Public[i]] {
			return cfg, ErrBindingMismatch
		}
		ids[dev.ID] = true
		keyIDs[dev.SigningKey.ID] = true
		pubs[cfg.Public[i]] = true
	}
	return cfg, nil
}

func commissionedPrivateDirectory(root string) error {
	dir, e := openLinuxEnrollmentDir(root)
	if e != nil {
		return e
	}
	return dir.Close()
}

// Bound the profile-directory inventory; refuse any partial or stale installation.
func commissionedFreshRoot(root string, expected string) bool {
	dir, e := openLinuxEnrollmentDir(root)
	if e != nil {
		return false
	}
	defer dir.Close()
	names, e := dir.Readdirnames(2)
	if e != nil && !errors.Is(e, io.EOF) {
		return false
	}
	if expected == "" {
		return len(names) == 0
	}
	return len(names) == 1 && names[0] == expected
}

func commissionedPipe(f *os.File) bool {
	if f == nil {
		return false
	}
	st, e := f.Stat()
	return e == nil && st.Mode()&os.ModeNamedPipe != 0
}

// Provision only the seven named OS-protected blobs, returning public pins.
// A failed partial provisioning remains failed; no automatic key replacement.
func ProvisionCommissionedSourceLab(root string, out *os.File) error {
	if !commissionedFreshRoot(root, "") || !commissionedPipe(out) {
		return ErrStoragePathRejected
	}
	dir := filepath.Join(root, "keys")
	if e := CreateLocalOperatorDirectory(dir); e != nil {
		return e
	}
	pins, e := provisionCommissionedSourceKeys(dir)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(pins)
}

// Single-use source role. No production listener, no enrollment mutation,
// no restart or fallback; fresh explicit protected keys and pinned bootstrap.
func RunCommissionedSourceLab(ctx context.Context, root, profile, role string, adminIn, adminOut, gatewayIn, gatewayOut *os.File) error {
	return runCommissionedSourceLab(ctx, root, profile, role, false, adminIn, adminOut, gatewayIn, gatewayOut)
}

// Explicit source-only key provisioning for the external retention role.
func ProvisionCommissionedIndependentSourceLab(root string, out *os.File) error {
	if !commissionedFreshRoot(root, "") || !commissionedPipe(out) {
		return ErrStoragePathRejected
	}
	dir := filepath.Join(root, "keys")
	if e := CreateLocalOperatorDirectory(dir); e != nil {
		return e
	}
	pins, e := provisionCommissionedIndependentSourceKeys(dir)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(pins)
}

// Only this explicit entry point may use the dedicated retention control pipes.
func RunCommissionedIndependentLiveSourceLab(ctx context.Context, root, profile string, adminIn, adminOut, gatewayIn, gatewayOut, retentionIn, retentionOut *os.File) error {
	return runCommissionedSourceLab(ctx, root, profile, "auditor", true, adminIn, adminOut, gatewayIn, gatewayOut, retentionIn, retentionOut)
}

// Explicit live laboratory source. All active control is independently signed.
func RunCommissionedLiveSourceLab(ctx context.Context, root, profile string, adminIn, adminOut, gatewayIn, gatewayOut *os.File) error {
	return runCommissionedSourceLab(ctx, root, profile, "auditor", true, adminIn, adminOut, gatewayIn, gatewayOut)
}

func runCommissionedSourceLab(ctx context.Context, root, profile, role string, liveMode bool, adminIn, adminOut, gatewayIn, gatewayOut *os.File, retentionPipes ...*os.File) (result error) {
	independent := len(retentionPipes) != 0
	if independent && (!liveMode || len(retentionPipes) != 2 || !commissionedPipe(retentionPipes[0]) || !commissionedPipe(retentionPipes[1])) {
		return ErrInvalidAuthority
	}
	if ctx == nil || ctx.Err() != nil || profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || (role != "admin" && role != "auditor") || !commissionedFreshRoot(root, "keys") || !commissionedPipe(adminIn) || !commissionedPipe(adminOut) || !commissionedPipe(gatewayIn) || !commissionedPipe(gatewayOut) {
		return ErrInvalidAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, commissionedSourceLabDuration)
	defer cancel()
	// Deadline closes blocked inherited pipes. The launcher must own these FDs.
	stop := context.AfterFunc(ctx, func() {
		adminIn.Close()
		adminOut.Close()
		gatewayIn.Close()
		gatewayOut.Close()
		commissionedCloseFiles(retentionPipes...)
	})
	defer stop()
	in := bufio.NewReaderSize(adminIn, commissionedSourceBootstrapMax)
	var cfg commissionedSourceBootstrap
	var live commissionedLiveSourceBootstrap
	var e error
	if liveMode {
		live, e = readCommissionedLiveSourceBootstrap(in)
		cfg = live.Source
	} else {
		cfg, e = readCommissionedSourceBootstrap(in)
	}
	if e != nil {
		return e
	}
	if !desktopPolicyRootSeparated(root, cfg.GatewayDir) || commissionedPrivateDirectory(filepath.Dir(cfg.GatewayDir)) != nil {
		return ErrStoragePathRejected
	}
	if _, e := os.Lstat(cfg.GatewayDir); !errors.Is(e, os.ErrNotExist) {
		return ErrStoragePathRejected
	}

	var keys [7]ed25519.PrivateKey
	if independent {
		keys, e = openCommissionedIndependentSourceKeys(filepath.Join(root, "keys"), cfg.SourcePins)
	} else {
		keys, e = openCommissionedSourceKeys(filepath.Join(root, "keys"), cfg.SourcePins)
	}
	if e != nil {
		return e
	}
	clearKeys := true
	defer func() {
		if clearKeys {
			for _, key := range keys {
				clear(key)
			}
		}
	}()
	var activeScope [32]byte
	if liveMode {
		cfg, e = runCommissionedSourcePreEnrollment(ctx, root, live, keys, in, adminIn, json.NewEncoder(adminOut), &activeScope)
		if e != nil {
			clearKeys = false
			return e
		}
	}
	pins := cfg.SourcePins
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	now := clock()
	for _, dev := range cfg.Devices {
		if now < dev.CredentialNotBefore || now >= dev.CredentialExpiresAt {
			return ErrPolicyDenied
		}
	}
	store, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "floor"), cfg.Route, pins[0], keys[0], now)
	if e != nil {
		return e
	}
	for i, dev := range cfg.Devices {
		state, e = store.enroll(ctx, state.Revision, now, dev, cfg.Public[i])
		if e != nil {
			return e
		}
	}
	anchorConfig := retentionAnchorConfig{Scope: store.scope, SourceOperator: cfg.Route.Key.SourceOperator, Profile: cfg.Route.Key.Profile, SourcePin: pins[0], AnchorPin: pins[2], ClockPin: pins[3]}
	floor, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
	if e != nil {
		return e
	}
	var policy *commissionedSourceAuthority
	if independent {
		external, e := commissionedIndependentRetentionConfig(cfg.Route, pins)
		if e != nil || external != anchorConfig {
			return ErrBindingMismatch
		}
		proxy, e := newCommissionedRetentionSourcePipe(external, retentionPipes[0], retentionPipes[1])
		if e != nil {
			return e
		}
		head, e := proxy.provision(ctx, floor)
		if e != nil {
			return e
		}
		policy, e = newCommissionedSourceAuthorityWithTrust(ctx, store, cfg.Route, keys[1], pins[1], cfg.RouteKID, proxy, head.Pin, clock)
		if e != nil {
			return e
		}
	} else {
		var seq atomic.Uint64
		anchorClock := func(callCtx context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
			if callCtx.Err() != nil {
				return retentionClockSample{}, callCtx.Err()
			}
			at := clock()
			s := retentionClockSample{Challenge: ch, Sequence: seq.Add(1), Lower: at, Upper: at + 1}
			s.Signature = [64]byte(ed25519.Sign(keys[3], retentionClockSigningBytes(s)))
			return s, nil
		}
		anchor, head, e := provisionRetentionAnchor(ctx, filepath.Join(root, "anchor"), anchorConfig, keys[2], floor, anchorClock)
		if e != nil {
			return e
		}
		policy, e = newCommissionedSourceAuthority(ctx, store, cfg.Route, keys[1], pins[1], cfg.RouteKID, anchor, head.Pin, anchorClock, clock)
		if e != nil {
			return e
		}
	}
	if e != nil {
		return e
	}
	ap, e := ACPResultSigningPurpose()
	if e != nil {
		return e
	}
	ep, e := EnrollmentResultSigningPurpose()
	if e != nil {
		return e
	}
	rkid := sha256.Sum256(pins[4][:])
	ekid := sha256.Sum256(pins[5][:])
	idem, e := NewFileIdempotencyStore(FileIdempotencyStoreConfig{Path: filepath.Join(root, "acp-idem"), DeploymentMode: IdempotencyDeploymentSingleNode, ReplicaCount: 1, MaxEntries: 256, MaxBytes: 8 << 20, CleanupGraceSeconds: 60, NowUnix: clock})
	if e != nil {
		return e
	}
	defer idem.Close()
	deny := commissionedLabEnrollmentDisabled{}
	runtime, e := NewSourceOperatorRuntime(SourceOperatorRuntimeConfig{SourceOperator: cfg.Route.Key.SourceOperator, Profile: cfg.Route.Key.Profile, ReplicaCount: 1, RequestKeys: policy, Authority: policy, Bootstrap: deny, Enrollment: deny, ACPResultSigner: commissionedLabResultSigner{keys[4], rkid, ap}, EnrollmentResultSigner: commissionedLabResultSigner{keys[5], ekid, ep}, Idempotency: idem, NowUnix: clock})
	if e != nil {
		return e
	}
	defer runtime.Close()
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return e
	}
	if serial.Sign() == 0 {
		return ErrInvalidAuthority
	}
	instant := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: instant.Add(-time.Minute), NotAfter: instant.Add(commissionedSourceLabDuration), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ed25519.PublicKey(pins[6][:]), keys[6])
	if e != nil {
		return e
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return e
	}
	defer listener.Close()
	server, e := NewSourceOperatorHTTPServer(listener.Addr().String(), runtime, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: keys[6]}}})
	if e != nil {
		return e
	}
	done := make(chan error, 1)
	go func() {
		err := server.ServeTLS(listener, "", "")
		if !errors.Is(err, http.ErrServerClosed) {
			cancel()
		}
		done <- err
	}()
	defer func() {
		shutdown, finish := context.WithTimeout(context.Background(), 5*time.Second)
		defer finish()
		if err := server.Shutdown(shutdown); err != nil {
			// The command exits on failure. Do not clear keys while a handler
			// could still be unwinding; process teardown owns that memory.
			clearKeys = false
			result = errors.Join(result, err, server.Close())
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			result = errors.Join(result, err)
		}
	}()
	ready := commissionedSourceReady{Op: "source_ready", Profile: profile, Endpoint: "https://" + listener.Addr().String(), TLS: der, ResultKey: pins[4], ResultKID: rkid[:], Revision: state.Revision, SourceConfig: wirepeer.RoadmapACPRetentionConfigV2{Scope: anchorConfig.Scope, SourceOperator: anchorConfig.SourceOperator, Profile: anchorConfig.Profile, SourcePin: pins[0], AnchorPin: pins[2], ClockPin: pins[3]}, Issuer: pins[1]}
	if e = json.NewEncoder(adminOut).Encode(ready); e != nil {
		return e
	}
	gatewayDone := make(chan error, 1)
	go func() {
		defer gatewayIn.Close()
		defer gatewayOut.Close()
		gatewayDone <- policy.serveCommissionedGatewayPipe(ctx, gatewayIn, gatewayOut, cfg.GatewayDir, cfg.Gateway)
	}()
	if liveMode {
		e = policy.serveCommissionedActiveAdminPipe(ctx, in, adminOut, activeScope, [2][32]byte{live.Admin, live.Auditor})
	} else {
		e = policy.serveCommissionedAdminPipe(ctx, in, adminOut, role)
	}
	// If admin rejects/disconnects, or exits early, close the gateway pipe.
	// Normal controller first closes the gateway side, then requests admin exit.
	gatewayIn.Close()
	gatewayOut.Close()
	select {
	case ge := <-gatewayDone:
		return errors.Join(e, ge)
	case <-ctx.Done():
		return errors.Join(e, ctx.Err())
	}
}
