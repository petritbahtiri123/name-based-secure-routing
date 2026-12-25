//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestCommissionedPreEnrollmentRealMTLS(t *testing.T) {
	f, _, cfg, _, old := desktopControllerFixtureWithStore(t, newSourceOperatorRuntimeFixture(t, idempotencyTestRoot(t)+"/pre-enroll.cbor", nil), NewMemoryEnrollmentStateStore())
	old.Close()
	second, pub2, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x92, 4)
	d1 := f.request.Device
	d2 := validACPRequest(second.KeyRef()).Device
	d2.ID = bytes32ForSeed(0x92)
	d1.CredentialGeneration = d1.SigningKey.Generation
	d2.CredentialGeneration = d2.SigningKey.Generation
	devices := []identity.DeviceIdentity{d1, d2}
	pubs := [][32]byte{f.requestKey.PublicKey, pub2}
	g, e := newCommissionedPreEnrollment(f.request.Key.SourceOperator, f.request.Key.Profile, f.now.Load, devices, pubs)
	if e != nil {
		t.Fatal(e)
	}
	defer g.close()
	var adminPub, auditPub [32]byte
	var adminKey, auditKey ed25519.PrivateKey
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") == "1" {
		root := idempotencyTestRoot(t)
		for i, path := range []string{filepath.Join(root, "precommission-admin.key"), filepath.Join(root, "precommission-auditor.key")} {
			pin, err := NewDesktopLabProtectedKey(path)
			if err != nil {
				t.Fatal(err)
			}
			key, err := OpenDesktopLabProtectedKey(path, pin)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				adminPub, adminKey = pin, key
			} else {
				auditPub, auditKey = pin, key
			}
		}
	} else {
		p, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		adminPub, adminKey = [32]byte(p), k
		p, k, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		auditPub, auditKey = [32]byte(p), k
	}
	defer clear(adminKey)
	defer clear(auditKey)
	operator, e := newCommissionedPreEnrollmentOperator(g, adminPub, auditPub)
	if e != nil {
		t.Fatal(e)
	}
	var seq [2]uint64
	dispatch := func(role, op string, owner [32]byte, code string, fp [32]byte) ([]identity.DeviceIdentity, [][32]byte, error) {
		ix := 0
		key := adminKey
		pub := adminPub
		if role == "auditor" {
			ix = 1
			key = auditKey
			pub = auditPub
		}
		seq[ix]++
		cmd := commissionedPreEnrollOperatorCommand{Scope: operator.scope, Principal: pub, Sequence: seq[ix], Op: op, Owner: owner, Code: code, Fingerprint: fp}
		raw, err := commissionedPreEnrollOperatorBytes(cmd)
		if err != nil {
			return nil, nil, err
		}
		defer clear(raw)
		return operator.apply(cmd, ed25519.Sign(key, raw))
	}
	freeze := func(role string) ([]identity.DeviceIdentity, [][32]byte, error) {
		return dispatch(role, "freeze", [32]byte{}, "", [32]byte{})
	}
	approve := func(role string, owner [32]byte, code string, fp [32]byte) error {
		_, _, err := dispatch(role, "approve", owner, code, fp)
		return err
	}
	f.runtime.bootstrap, f.runtime.enrollment = g, g
	srv := newHTTP2TLSServer(t, desktopLabPairingHandler(g, f.runtime))
	srv.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	srv.TLS.ClientCAs = g.clientCAPool()
	srv.TLS.Time = func() time.Time { return time.Unix(int64(f.now.Load()), 0) }
	srv.StartTLS()
	defer srv.Close()
	cfg.Provider.Endpoint = srv.URL
	cfg.Provider.TLSConfig = testTLSConfig(t, srv)
	cfg.Provider.TLSConfig.Time = srv.TLS.Time
	// Real TLS connection without a bootstrap client certificate must be 403,
	// not a generic connection failure or a signed enrollment acceptance.
	transport, e := newBoundedHTTP2Client(cfg.Provider.Endpoint, cfg.Provider.TLSConfig, cfg.Provider.Options)
	if e != nil {
		t.Fatal(e)
	}
	defer transport.Close()
	wire, e := SignEnrollmentRequest(t.Context(), f.enrollmentRequest(), f.requestSigner)
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/acp/enroll", bytes.NewReader(wire))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/cose")
	response, e := transport.client.Do(request)
	if e != nil {
		t.Fatal("missing certificate transport", e)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatal("missing certificate accepted", response.StatusCode)
	}
	unknown, pub3, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x94, 4)
	third := f.enrollmentRequest()
	ref := unknown.KeyRef()
	third.DeviceSigningKey = EnrollmentDeviceSigningKey{PublicKey: pub3, KeyID: ref.ID, Purpose: ref.Purpose, Generation: ref.Generation, Thumbprint: ref.Thumbprint}
	third.RequestID[0] ^= 0x55
	wire, e = SignEnrollmentRequest(t.Context(), third, unknown)
	if e != nil {
		t.Fatal(e)
	}
	csr, temp := desktopLabCSR(t)
	defer clear(temp)
	ex, e := newDesktopLabHTTPExchange(cfg.Provider)
	if e != nil {
		t.Fatal(e)
	}
	defer ex.Close()
	if _, _, e = ex.Submit(t.Context(), wire, csr); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("unlisted key admitted", e)
	}
	cfg2 := cfg
	cfg2.Provider.Signer = second
	cfg2.EnrollmentStore = NewMemoryEnrollmentStateStore()
	var controllers [2]*desktopEnrollmentController
	var pending [2]desktopLabPending
	for i, c := range []HTTPRuntimeConfig{cfg, cfg2} {
		exchange, e := newDesktopLabHTTPExchange(c.Provider)
		if e != nil {
			t.Fatal(e)
		}
		defer exchange.Close()
		controllers[i], e = newDesktopEnrollmentController(c, g.clientCAPool(), exchange)
		if e != nil {
			t.Fatal(e)
		}
		defer controllers[i].Close()
		pending[i], e = controllers[i].RequestAccess(t.Context())
		if e != nil {
			t.Fatal(e)
		}
	}
	if _, _, e = freeze("admin"); e == nil {
		t.Fatal("freeze before enrollment")
	}
	if _, _, e = controllers[0].CompleteEnrollment(t.Context()); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("unapproved enrollment", e)
	}
	if e = approve("auditor", d1.ID, pending[0].Code, pending[0].Fingerprint); e == nil {
		t.Fatal("auditor approved")
	}
	if e = approve("admin", d1.ID, pending[0].Code, pending[1].Fingerprint); e == nil {
		t.Fatal("cross fingerprint accepted")
	}
	wrong := []byte(pending[0].Code)
	if wrong[0] == '0' {
		wrong[0] = '1'
	} else {
		wrong[0] = '0'
	}
	if e = approve("admin", d1.ID, string(wrong), pending[0].Fingerprint); e == nil {
		t.Fatal("wrong code accepted")
	}
	if e = approve("admin", d1.ID, pending[0].Code, pending[0].Fingerprint); e != nil {
		t.Fatal(e)
	}
	if _, _, e = controllers[1].CompleteEnrollment(t.Context()); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("cross approval", e)
	}
	if e = approve("admin", d2.ID, pending[1].Code, pending[1].Fingerprint); e != nil {
		t.Fatal(e)
	}
	for i, c := range controllers {
		runtime, dev, e := c.CompleteEnrollment(t.Context())
		if e != nil {
			t.Fatal("actual mTLS enrollment", i, e)
		}
		if runtime.Ready() || dev != devices[i] {
			t.Fatal("unexpected identity or application readiness")
		}
		runtime.Close()
	}
	if _, _, e = freeze("auditor"); e == nil {
		t.Fatal("auditor froze roster")
	}
	ds, ps, e := freeze("admin")
	if e != nil || len(ds) != 2 || len(ps) != 2 || ds[0] != d1 || ds[1] != d2 || ps[0] != pubs[0] || ps[1] != pubs[1] {
		t.Fatal("wrong verified roster", e)
	}
	if _, _, e = freeze("admin"); e == nil {
		t.Fatal("second freeze")
	}
	if f.authority.callCount() != 0 {
		t.Fatal("pre-enrollment issued an application grant")
	}
}

// Operator proof uses a pinned key, not the role string sent by a caller.
func TestCommissionedPreEnrollmentOperatorProof(t *testing.T) {
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	signer, pub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x93, 4)
	d := validACPRequest(signer.KeyRef()).Device
	d.CredentialGeneration = d.SigningKey.Generation
	d.CredentialNotBefore = clock() - 1
	d.CredentialExpiresAt = clock() + 600
	g, e := newCommissionedPreEnrollment(d.SourceOperatorID, "nbsr-federation-dev-v1", clock, []identity.DeviceIdentity{d}, [][32]byte{pub})
	if e != nil {
		t.Fatal(e)
	}
	defer g.close()
	adminPub, adminKey, _ := ed25519.GenerateKey(rand.Reader)
	auditPub, auditKey, _ := ed25519.GenerateKey(rand.Reader)
	a, e := newCommissionedPreEnrollmentOperator(g, [32]byte(adminPub), [32]byte(auditPub))
	if e != nil {
		t.Fatal(e)
	}
	other, e := newCommissionedPreEnrollmentOperator(g, [32]byte(adminPub), [32]byte(auditPub))
	if e != nil {
		t.Fatal(e)
	}
	command := commissionedPreEnrollOperatorCommand{Scope: a.scope, Principal: [32]byte(adminPub), Sequence: 1, Op: "freeze"}
	raw, _ := commissionedPreEnrollOperatorBytes(command)
	sig := ed25519.Sign(adminKey, raw)
	if _, _, e = other.apply(command, sig); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("cross session proof", e)
	}
	forged := ed25519.Sign(auditKey, raw)
	if _, _, e = a.apply(command, forged); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("forged role", e)
	}
	if _, _, e = a.apply(command, sig); !errors.Is(e, ErrNotReady) {
		t.Fatal("authentic admin before enrollment", e)
	}
	if _, _, e = a.apply(command, sig); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("operator replay", e)
	}
	command.Principal = [32]byte(auditPub)
	raw, _ = commissionedPreEnrollOperatorBytes(command)
	sig = ed25519.Sign(auditKey, raw)
	if _, _, e = a.apply(command, sig); !errors.Is(e, ErrBootstrapUnauthorized) {
		t.Fatal("auditor freeze", e)
	}
}

func TestCommissionedPreEnrollmentBounds(t *testing.T) {
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	devices := make([]identity.DeviceIdentity, desktopMultiPolicyCapacity)
	pubs := make([][32]byte, len(devices))
	for i := range devices {
		signer, pub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, byte(0x20+i), 4)
		d := validACPRequest(signer.KeyRef()).Device
		d.ID = bytes32ForSeed(byte(0x20 + i))
		d.CredentialGeneration = d.SigningKey.Generation
		d.CredentialNotBefore = clock() - 1
		d.CredentialExpiresAt = clock() + 600
		devices[i] = d
		pubs[i] = pub
	}
	operator, profile := devices[0].SourceOperatorID, "nbsr-federation-dev-v1"
	if g, e := newCommissionedPreEnrollment(operator, profile, clock, nil, nil); e == nil {
		g.close()
		t.Fatal("empty roster accepted")
	}
	if g, e := newCommissionedPreEnrollment(operator, profile, clock, append(devices, devices[0]), append(pubs, pubs[0])); e == nil {
		g.close()
		t.Fatal("capacity exceeded")
	}
	if g, e := newCommissionedPreEnrollment(operator, profile, clock, []identity.DeviceIdentity{devices[0], devices[0]}, [][32]byte{pubs[0], pubs[0]}); e == nil {
		g.close()
		t.Fatal("duplicate accepted")
	}
	if g, e := newCommissionedPreEnrollment(operator, profile, clock, devices[:1], pubs[1:2]); e == nil {
		g.close()
		t.Fatal("public pin mismatch")
	}
	g, e := newCommissionedPreEnrollment(operator, profile, clock, devices, pubs)
	if e != nil {
		t.Fatal(e)
	}
	defer g.close()
	if len(g.rows) != desktopMultiPolicyCapacity {
		t.Fatal("capacity not exact")
	}
	if _, _, e = g.freeze("admin"); !errors.Is(e, ErrNotReady) {
		t.Fatal("unverified candidate roster freeze", e)
	}
}
