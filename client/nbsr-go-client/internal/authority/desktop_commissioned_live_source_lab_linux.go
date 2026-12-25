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
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Exact alternate lab bootstrap. The existing static bootstrap is unchanged.
type commissionedLiveSourceBootstrap struct {
	Source         commissionedSourceBootstrap
	Admin, Auditor [32]byte
}
type commissionedLiveSourceReady struct {
	Op, Profile, Endpoint        string
	TLS                          []byte
	ClientCAs                    [][]byte
	Scope, EnrollmentKey, ACPKey [32]byte
	EnrollmentKID, ACPKID        []byte
}
type commissionedLiveSourceControl struct {
	Command   commissionedPreEnrollOperatorCommand
	Signature []byte
}
type commissionedLiveSourceReply struct {
	Op, Profile      string
	Principal, Scope [32]byte
	Sequence         uint64
}

func readCommissionedLiveSourceBootstrap(in *bufio.Reader) (commissionedLiveSourceBootstrap, error) {
	var live commissionedLiveSourceBootstrap
	if e := readCommissionedGatewayValue(in, &live, commissionedSourceBootstrapMax); e != nil {
		return live, e
	}
	raw, e := json.Marshal(live.Source)
	if e != nil {
		return live, e
	}
	if _, e = readCommissionedSourceBootstrap(bufio.NewReaderSize(bytes.NewReader(append(raw, '\n')), commissionedSourceBootstrapMax)); e != nil {
		return live, e
	}
	if live.Admin == ([32]byte{}) || live.Auditor == ([32]byte{}) || live.Admin == live.Auditor {
		return live, ErrBindingMismatch
	}
	seen := append(append([][32]byte{}, live.Source.SourcePins[:]...), live.Source.Public...)
	seen = append(seen, live.Source.Gateway)
	for _, pin := range seen {
		if pin == live.Admin || pin == live.Auditor {
			return live, ErrBindingMismatch
		}
	}
	return live, nil
}

type commissionedPreEnrollmentDeny struct{}

func (commissionedPreEnrollmentDeny) ResolveDeviceACPRequestKey(context.Context, []byte, uint64) (DeviceACPRequestKey, error) {
	return DeviceACPRequestKey{}, ErrUnknownIdentity
}
func (commissionedPreEnrollmentDeny) CurrentAuthorityGeneration(context.Context, string, string) (AuthorityGeneration, error) {
	return 0, ErrPolicyDenied
}
func (commissionedPreEnrollmentDeny) DecideAuthority(context.Context, VerifiedACPRequest) (ACPDecision, error) {
	return ACPDecision{}, ErrPolicyDenied
}

// The source's exact TLS/result pins are used for this temporary endpoint.
// The registered roster and any normal ACP authority are not constructed
// until all expected devices actually complete the authenticated admission.
func runCommissionedSourcePreEnrollment(ctx context.Context, root string, live commissionedLiveSourceBootstrap, keys [7]ed25519.PrivateKey, in *bufio.Reader, adminIn *os.File, out *json.Encoder, activeScope *[32]byte) (cfg commissionedSourceBootstrap, result error) {
	cfg = live.Source
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	gate, e := newCommissionedPreEnrollment(cfg.Route.Key.SourceOperator, cfg.Route.Key.Profile, clock, cfg.Devices, cfg.Public)
	if e != nil {
		return cfg, e
	}
	defer gate.close()
	operator, e := newCommissionedPreEnrollmentOperator(gate, live.Admin, live.Auditor)
	if e != nil {
		return cfg, e
	}
	ap, e := ACPResultSigningPurpose()
	if e != nil {
		return cfg, e
	}
	ep, e := EnrollmentResultSigningPurpose()
	if e != nil {
		return cfg, e
	}
	akid := sha256.Sum256(cfg.SourcePins[4][:])
	ekid := sha256.Sum256(cfg.SourcePins[5][:])
	idem, e := NewFileIdempotencyStore(FileIdempotencyStoreConfig{Path: filepath.Join(root, "pre-enrollment-idem"), DeploymentMode: IdempotencyDeploymentSingleNode, ReplicaCount: 1, MaxEntries: 256, MaxBytes: 8 << 20, CleanupGraceSeconds: 60, NowUnix: clock})
	if e != nil {
		return cfg, e
	}
	defer idem.Close()
	deny := commissionedPreEnrollmentDeny{}
	runtime, e := NewSourceOperatorRuntime(SourceOperatorRuntimeConfig{SourceOperator: cfg.Route.Key.SourceOperator, Profile: cfg.Route.Key.Profile, ReplicaCount: 1, RequestKeys: deny, Authority: deny, Bootstrap: gate, Enrollment: gate, ACPResultSigner: commissionedLabResultSigner{keys[4], akid, ap}, EnrollmentResultSigner: commissionedLabResultSigner{keys[5], ekid, ep}, Idempotency: idem, NowUnix: clock})
	if e != nil {
		return cfg, e
	}
	defer runtime.Close()
	serial, e := desktopLabSerial()
	if e != nil {
		return cfg, e
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(commissionedSourceLabDuration), DNSNames: []string{"localhost"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ed25519.PublicKey(cfg.SourcePins[6][:]), keys[6])
	if e != nil {
		return cfg, e
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		return cfg, e
	}
	defer listener.Close()
	server, e := NewSourceOperatorHTTPServer(listener.Addr().String(), runtime, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: keys[6]}}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: gate.clientCAPool()})
	if e != nil {
		return cfg, e
	}
	// Even a valid PoP must not reach ACP before the durable roster exists.
	server.Handler = desktopLabPairingHandler(gate, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/acp/enroll" {
			runtime.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	done := make(chan error, 1)
	go func() {
		err := server.ServeTLS(listener, "", "")
		if !errors.Is(err, http.ErrServerClosed) {
			adminIn.Close()
		}
		done <- err
	}()
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := server.Shutdown(shutdown); e != nil {
			result = errors.Join(result, e, server.Close())
		}
		if e := <-done; !errors.Is(e, http.ErrServerClosed) {
			result = errors.Join(result, e)
		}
	}()
	ready := commissionedLiveSourceReady{Op: "enrollment_ready", Profile: wirepeer.RoadmapAuthorityV3CommissionedProfileName, Endpoint: "https://" + listener.Addr().String(), TLS: der, Scope: operator.scope, EnrollmentKey: cfg.SourcePins[5], EnrollmentKID: ekid[:], ACPKey: cfg.SourcePins[4], ACPKID: akid[:]}
	for _, r := range gate.rows {
		ready.ClientCAs = append(ready.ClientCAs, bytes.Clone(r.gate.ca.Raw))
	}
	if e = out.Encode(ready); e != nil {
		return cfg, e
	}
	for n := 0; n < commissionedAdminMaxCommands; n++ {
		if ctx.Err() != nil {
			return cfg, ctx.Err()
		}
		var c commissionedLiveSourceControl
		if e = readCommissionedGatewayValue(in, &c, commissionedAdminMaxLine); e != nil {
			return cfg, e
		}
		ds, ps, e := operator.apply(c.Command, c.Signature)
		response := commissionedLiveSourceReply{Op: "rejected", Profile: ready.Profile, Scope: ready.Scope, Principal: c.Command.Principal, Sequence: c.Command.Sequence}
		if e == nil && c.Command.Op == "approve" {
			response.Op = "approved"
		}
		if e == nil && c.Command.Op == "freeze" {
			response.Op = "frozen"
			cfg.Devices, cfg.Public = ds, ps
		}
		if e = out.Encode(response); e != nil {
			return cfg, e
		}
		if response.Op == "frozen" {
			*activeScope = commissionedActiveScope(operator.scope)
			return cfg, nil
		}
	}
	return cfg, ErrInvalidAuthority
}
