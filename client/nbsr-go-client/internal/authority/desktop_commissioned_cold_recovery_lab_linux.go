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
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// This separate lab mode reopens only administrative state and the protected
// identity. It never launches a gateway, restores an issued grant or uses
// the previous live ACP idempotency cache.
type commissionedRecoveryBootstrap struct {
	Source    commissionedSourceBootstrap
	Anchor    retentionAnchorRecord
	AnchorPin [32]byte
}
type commissionedRecoveryReady struct {
	Source commissionedSourceReady
	Rows   []commissionedAdminRow
}

func recoveryRosterMatches(st desktopMultiPolicySnapshot, cfg commissionedSourceBootstrap) bool {
	if len(st.Rows) != len(cfg.Devices) || len(cfg.Devices) != len(cfg.Public) {
		return false
	}
	for _, r := range st.Rows {
		found := false
		for i, d := range cfg.Devices {
			if r.Device == d && r.PublicKey == cfg.Public[i] {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
func recoverCommissionedMultiStore(ctx context.Context, root string, cfg commissionedSourceBootstrap, keys [7]ed25519.PrivateKey, trust *commissionedRetentionSourcePipe, expected [32]byte) (*desktopMultiPolicyStore, desktopMultiPolicySnapshot, retentionAnchorHead, error) {
	var zero desktopMultiPolicySnapshot
	var zh retentionAnchorHead
	s, e := newDesktopMultiPolicyStore(filepath.Join(root, "state"), filepath.Join(root, "floor"), cfg.Route, cfg.SourcePins[0], keys[0])
	if e != nil {
		return nil, zero, zh, e
	}
	f, e := s.floor.Load(ctx, s.floor.sourceOperator, s.floor.profile)
	if e != nil {
		return nil, zero, zh, e
	}
	prior, e := s.readMulti(f)
	if e != nil || prior.ClockInvalid || !recoveryRosterMatches(prior, cfg) {
		return nil, zero, zh, ErrFloorInvalid
	}
	if f.Generation != trust.head.Body.SourceRevision || f.Checkpoint != trust.head.Body.SourceCheckpoint {
		return nil, zero, zh, ErrFloorInvalid
	}
	// No independent I/O while either source file lock is held. An authentic
	// fresh clock sample must corroborate the exact previously retained floor.
	fresh, e := queryRetentionReadback(ctx, trust.cfg, f, expected, trust.readback)
	if e != nil || fresh.ClockLower < prior.ObservedAt {
		return nil, zero, zh, ErrFloorInvalid
	}
	if f.Generation >= ^AuthorityGeneration(0)-1 {
		return nil, zero, zh, ErrFloorInvalid
	}
	if _, e = os.Lstat(filepath.Join(root, "recovery-idem")); !os.IsNotExist(e) {
		return nil, zero, zh, ErrStoragePathRejected
	}
	var next desktopMultiPolicySnapshot
	e = s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(path string, current SignedGenerationFloor) error {
			if current.Generation != f.Generation || current.Checkpoint != f.Checkpoint || !bytes.Equal(current.SignedEvidence, f.SignedEvidence) {
				return ErrFloorInvalid
			}
			st, e := s.readMulti(current)
			if e != nil || st.ClockInvalid || !recoveryRosterMatches(st, cfg) || fresh.ClockLower < st.ObservedAt {
				return ErrFloorInvalid
			}
			st.Revision++
			st.ObservedAt = fresh.ClockLower
			for i := range st.Rows {
				r := &st.Rows[i]
				switch r.Phase {
				case desktopPolicyAllowed:
					r.Phase = desktopPolicyEnrolled
					r.EntitlementStart = 0
					r.EntitlementUntil = 0
					r.Revision = st.Revision
				case desktopPolicyIssued:
					r.Phase = desktopPolicyRevoking
					r.Revision = st.Revision
				}
			}
			if e = s.writeMulti(ctx, st, path); e != nil {
				return e
			}
			next = st
			return nil
		})
	})
	if e != nil {
		return nil, zero, zh, e
	}
	after, e := s.floor.Load(ctx, s.floor.sourceOperator, s.floor.profile)
	if e != nil || after.Generation != f.Generation+1 || after.Generation != next.Revision {
		return nil, zero, zh, ErrFloorInvalid
	}
	head, e := trust.advance(ctx, expected, after)
	if e != nil || head.Body.SourceRevision != after.Generation || head.Body.SourceCheckpoint != after.Checkpoint {
		return nil, zero, zh, ErrFloorInvalid
	}
	return s, next, head, nil
}

type commissionedRecoveryDeny struct{ *commissionedSourceAuthority }

func (d commissionedRecoveryDeny) DecideAuthority(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
	d.control.Lock()
	defer d.control.Unlock()
	if e := d.currentHeadLocked(ctx); e != nil {
		return ACPDecision{}, e
	}
	return ACPDecision{Status: ACPResultStatusPolicyDenied, AuthorityGeneration: req.AuthorityGeneration()}, nil
}

func RunCommissionedColdSourceRecoveryLab(ctx context.Context, root, profile string, in, out, retIn, retOut *os.File) (result error) {
	phase := "bootstrap"
	defer func() {
		if result != nil {
			fmt.Fprintln(os.Stderr, "cold recovery rejected at", phase)
		}
	}()
	if ctx == nil || ctx.Err() != nil || profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || commissionedPrivateDirectory(root) != nil {
		return ErrInvalidAuthority
	}
	files := []*os.File{in, out, retIn, retOut}
	for i, f := range files {
		if !commissionedPipe(f) {
			return ErrInvalidAuthority
		}
		st, e := f.Stat()
		if e != nil {
			return e
		}
		for _, prior := range files[:i] {
			p, e := prior.Stat()
			if e != nil || os.SameFile(st, p) {
				return ErrInvalidAuthority
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, commissionedSourceLabDuration)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { commissionedCloseFiles(files...) })
	defer stop()
	reader := bufio.NewReaderSize(in, commissionedSourceBootstrapMax)
	var b commissionedRecoveryBootstrap
	if e := readCommissionedGatewayValue(reader, &b, commissionedSourceBootstrapMax); e != nil {
		return e
	}
	raw, e := json.Marshal(b.Source)
	if e != nil {
		return e
	}
	cfg, e := readCommissionedSourceBootstrap(bufio.NewReaderSize(bytes.NewReader(append(raw, '\n')), commissionedSourceBootstrapMax))
	if e != nil {
		return e
	}
	if !desktopPolicyRootSeparated(root, cfg.GatewayDir) {
		return ErrStoragePathRejected
	}
	for _, name := range []string{"anchor", "clock"} {
		if _, e = os.Lstat(filepath.Join(root, name)); !os.IsNotExist(e) {
			return ErrStoragePathRejected
		}
	}
	phase = "protected identity"
	keys, e := openCommissionedIndependentSourceKeys(filepath.Join(root, "keys"), cfg.SourcePins)
	if e != nil {
		return e
	}
	clearKeys := true
	defer func() {
		if clearKeys {
			for _, k := range keys {
				clear(k)
			}
		}
	}()
	trustCfg, e := commissionedIndependentRetentionConfig(cfg.Route, cfg.SourcePins)
	if e != nil {
		return e
	}
	anchorRaw, e := json.Marshal(b.Anchor)
	if e != nil || !retentionRecordValid(trustCfg, b.Anchor) || sha256.Sum256(anchorRaw) != b.AnchorPin {
		return ErrFloorInvalid
	}
	trust, e := newCommissionedRetentionSourcePipe(trustCfg, retIn, retOut)
	if e != nil {
		return e
	}
	trust.head = retentionAnchorHead{Record: b.Anchor, Body: b.Anchor.Body, Pin: b.AnchorPin}
	phase = "anchored quarantine"
	store, state, head, e := recoverCommissionedMultiStore(ctx, root, cfg, keys, trust, b.AnchorPin)
	if e != nil {
		return e
	}
	pins := cfg.SourcePins
	now := func() uint64 { return uint64(time.Now().Unix()) }
	phase = "fresh readback"
	policy, e := newCommissionedSourceAuthorityWithTrust(ctx, store, cfg.Route, keys[1], pins[1], cfg.RouteKID, trust, head.Pin, now)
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
	rk, ek := sha256.Sum256(pins[4][:]), sha256.Sum256(pins[5][:])
	// Fresh deny-only cache, never reuse an older positive ACP response.
	// This same-host recovery profile is intentionally single-use.
	phase = "deny-only cache"
	recoveryCache := filepath.Join(root, "recovery-idem")
	if e = os.Mkdir(recoveryCache, 0700); e != nil {
		return ErrStoragePathRejected
	}
	idem, e := NewFileIdempotencyStore(FileIdempotencyStoreConfig{Path: filepath.Join(recoveryCache, "deny.json"), DeploymentMode: IdempotencyDeploymentSingleNode, ReplicaCount: 1, MaxEntries: 256, MaxBytes: 8 << 20, CleanupGraceSeconds: 60, NowUnix: now})
	if e != nil {
		return e
	}
	defer idem.Close()
	deny := commissionedLabEnrollmentDisabled{}
	phase = "deny-only runtime"
	runtime, e := NewSourceOperatorRuntime(SourceOperatorRuntimeConfig{SourceOperator: cfg.Route.Key.SourceOperator, Profile: cfg.Route.Key.Profile, ReplicaCount: 1, RequestKeys: policy, Authority: commissionedRecoveryDeny{policy}, Bootstrap: deny, Enrollment: deny, ACPResultSigner: commissionedLabResultSigner{keys[4], rk, ap}, EnrollmentResultSigner: commissionedLabResultSigner{keys[5], ek, ep}, Idempotency: idem, NowUnix: now})
	if e != nil {
		return e
	}
	defer runtime.Close()
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil || serial.Sign() == 0 {
		return ErrInvalidAuthority
	}
	instant := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: instant.Add(-time.Minute), NotAfter: instant.Add(commissionedSourceLabDuration), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ed25519.PublicKey(pins[6][:]), keys[6])
	if e != nil {
		return e
	}
	phase = "listener"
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
		x := server.ServeTLS(listener, "", "")
		if !errors.Is(x, http.ErrServerClosed) {
			cancel()
		}
		done <- x
	}()
	defer func() {
		shutdown, finish := context.WithTimeout(context.Background(), 5*time.Second)
		defer finish()
		if e := server.Shutdown(shutdown); e != nil {
			clearKeys = false
			result = errors.Join(result, e, server.Close())
		}
		if e := <-done; !errors.Is(e, http.ErrServerClosed) {
			result = errors.Join(result, e)
		}
	}()
	ready := commissionedRecoveryReady{Source: commissionedSourceReady{Op: "recovery_ready", Profile: profile, Endpoint: "https://" + listener.Addr().String(), TLS: der, ResultKey: pins[4], ResultKID: rk[:], Revision: state.Revision, SourceConfig: wirepeer.RoadmapACPRetentionConfigV2{Scope: trustCfg.Scope, SourceOperator: trustCfg.SourceOperator, Profile: trustCfg.Profile, SourcePin: pins[0], AnchorPin: pins[2], ClockPin: pins[3]}, Issuer: pins[1]}}
	for _, r := range state.Rows {
		ready.Rows = append(ready.Rows, commissionedAdminRow{Owner: r.Device.ID, Phase: r.Phase, EntitlementUntil: r.EntitlementUntil})
	}
	phase = "ready"
	if e = json.NewEncoder(out).Encode(ready); e != nil {
		return e
	}
	// Only close is accepted on the private operator pipe; no grant or reopen.
	var closeFrame struct{ Op string }
	if e = readCommissionedGatewayValue(reader, &closeFrame, commissionedAdminMaxLine); e != nil || closeFrame.Op != "close" {
		return ErrInvalidAuthority
	}
	return nil
}
