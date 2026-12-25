//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"sync"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Bounded pre-commission admission for an explicitly pinned candidate roster.
// No service grants or authority mutation here. The roster may be frozen once
// only after each separate real mTLS enrollment consumed its one-use proof.
// The local authenticated operator boundary, not HTTP, supplies the role.
type commissionedPreEnrollment struct {
	mu                sync.Mutex
	operator, profile string
	now               func() uint64
	rows              []*commissionedPreEnrollmentRow
	byKey, byOwner    map[[32]byte]*commissionedPreEnrollmentRow
	frozen            bool
}
type commissionedPreEnrollmentRow struct {
	parent   *commissionedPreEnrollment
	expected identity.DeviceIdentity
	public   [32]byte
	gate     *desktopBootstrapLab
	accepted bool
}

func newCommissionedPreEnrollment(operator, profile string, now func() uint64, devices []identity.DeviceIdentity, public [][32]byte) (*commissionedPreEnrollment, error) {
	if !validTextID(operator) || !validTextID(profile) || now == nil || len(devices) == 0 || len(devices) > desktopMultiPolicyCapacity || len(devices) != len(public) {
		return nil, ErrInvalidAuthority
	}
	g := &commissionedPreEnrollment{operator: operator, profile: profile, now: now, byKey: map[[32]byte]*commissionedPreEnrollmentRow{}, byOwner: map[[32]byte]*commissionedPreEnrollmentRow{}}
	seen := map[[32]byte]bool{}
	ok := false
	defer func() {
		if !ok {
			g.close()
		}
	}()
	for i, dev := range devices {
		if validateEnrollmentDeviceIdentity(dev) != nil || validateEnrollmentDeviceIdentityTemporal(dev, now()) != nil || dev.SourceOperatorID != operator || dev.CredentialGeneration != dev.SigningKey.Generation || public[i] == ([32]byte{}) || sha256.Sum256(public[i][:]) != dev.SigningKey.Thumbprint || g.byOwner[dev.ID] != nil || g.byKey[dev.SigningKey.ID] != nil || seen[public[i]] {
			return nil, ErrBindingMismatch
		}
		row := &commissionedPreEnrollmentRow{parent: g, expected: copyDeviceIdentity(dev), public: public[i]}
		gate, e := newDesktopBootstrapLab(operator, profile, now, row)
		if e != nil {
			return nil, e
		}
		row.gate = gate
		g.rows = append(g.rows, row)
		g.byKey[dev.SigningKey.ID] = row
		g.byOwner[dev.ID] = row
		seen[public[i]] = true
	}
	ok = true
	return g, nil
}
func (r *commissionedPreEnrollmentRow) matches(k EnrollmentDeviceSigningKey) bool {
	return k.PublicKey == r.public && k.KeyID == r.expected.SigningKey.ID && k.Thumbprint == r.expected.SigningKey.Thumbprint && k.Generation == r.expected.SigningKey.Generation && k.Purpose == r.expected.SigningKey.Purpose
}
func (g *commissionedPreEnrollment) rowFor(k EnrollmentDeviceSigningKey) (*commissionedPreEnrollmentRow, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.byKey[k.KeyID]
	if g.frozen || r == nil || !r.matches(k) {
		return nil, ErrBootstrapUnauthorized
	}
	return r, nil
}
func (g *commissionedPreEnrollment) rowForWire(wire []byte) (*commissionedPreEnrollmentRow, error) {
	req, status, e := authenticateEnrollmentForServer(wire, g.operator, g.profile, g.now())
	if e != nil || status != "" {
		return nil, ErrBootstrapUnauthorized
	}
	return g.rowFor(req.Payload().DeviceSigningKey)
}
func (g *commissionedPreEnrollment) Submit(ctx context.Context, wire, csr []byte) (string, [32]byte, error) {
	r, e := g.rowForWire(wire)
	if e != nil {
		return "", [32]byte{}, e
	}
	return r.gate.Submit(ctx, wire, csr)
}
func (g *commissionedPreEnrollment) Issue(ctx context.Context, wire, csr, proof []byte) ([]byte, error) {
	r, e := g.rowForWire(wire)
	if e != nil {
		return nil, e
	}
	return r.gate.Issue(ctx, wire, csr, proof)
}
func (g *commissionedPreEnrollment) clientCAPool() *x509.CertPool {
	pool := x509.NewCertPool()
	for _, r := range g.rows {
		pool.AddCert(r.gate.ca)
	}
	return pool
}

// The existing gate validates the exact approved leaf, TLS 1.3, h2 and CA
// chain; no inference from HTTP peer address, label, or short code.
func (g *commissionedPreEnrollment) AuthorizeInitialEnrollment(ctx context.Context, request *http.Request) (BootstrapAuthorization, error) {
	g.mu.Lock()
	frozen := g.frozen
	g.mu.Unlock()
	if frozen {
		return BootstrapAuthorization{}, ErrBootstrapUnauthorized
	}
	for _, r := range g.rows {
		if auth, e := r.gate.AuthorizeInitialEnrollment(ctx, request); e == nil {
			return auth, nil
		}
	}
	return BootstrapAuthorization{}, ErrBootstrapUnauthorized
}
func (g *commissionedPreEnrollment) DecideInitialEnrollment(ctx context.Context, auth BootstrapAuthorization, req VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
	r, e := g.rowFor(req.Payload().DeviceSigningKey)
	if e != nil {
		return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
	}
	return r.gate.DecideInitialEnrollment(ctx, auth, req)
}

// Invoked only after the per-row gate succeeded at its exact TLS/request
// binding. No additional authority action or trust in request-supplied ID.
func (r *commissionedPreEnrollmentRow) DecideInitialEnrollment(ctx context.Context, auth BootstrapAuthorization, req VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
	g := r.parent
	g.mu.Lock()
	defer g.mu.Unlock()
	payload := req.Payload()
	if ctx == nil || ctx.Err() != nil || g.frozen || r.accepted || auth.Subject == "" || payload.SourceOperator != g.operator || payload.Profile != g.profile || !r.matches(payload.DeviceSigningKey) || validateEnrollmentResultBinding(payload, r.expected) != nil || validateEnrollmentDeviceIdentityTemporal(r.expected, g.now()) != nil {
		return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
	}
	r.accepted = true
	d := copyDeviceIdentity(r.expected)
	return EnrollmentDecision{Status: EnrollmentStatusAccepted, DeviceIdentity: &d}, nil
}
func (g *commissionedPreEnrollment) approve(role string, owner [32]byte, code string, fingerprint [32]byte) error {
	g.mu.Lock()
	r := g.byOwner[owner]
	allowed := !g.frozen && role == "admin" && r != nil
	g.mu.Unlock()
	if !allowed {
		return ErrBootstrapUnauthorized
	}
	return r.gate.approve(code, fingerprint)
}
func (g *commissionedPreEnrollment) freeze(role string) ([]identity.DeviceIdentity, [][32]byte, error) {
	g.mu.Lock()
	if role != "admin" || g.frozen {
		g.mu.Unlock()
		return nil, nil, ErrBootstrapUnauthorized
	}
	devices := make([]identity.DeviceIdentity, 0, len(g.rows))
	public := make([][32]byte, 0, len(g.rows))
	for _, r := range g.rows {
		if !r.accepted || validateEnrollmentDeviceIdentityTemporal(r.expected, g.now()) != nil {
			g.mu.Unlock()
			return nil, nil, ErrNotReady
		}
		devices = append(devices, copyDeviceIdentity(r.expected))
		public = append(public, r.public)
	}
	g.frozen = true
	g.mu.Unlock()
	for _, r := range g.rows {
		r.gate.withdraw()
	}
	return devices, public, nil
}
func (g *commissionedPreEnrollment) close() {
	g.mu.Lock()
	g.frozen = true
	g.mu.Unlock()
	for _, r := range g.rows {
		r.gate.withdraw()
	}
}
