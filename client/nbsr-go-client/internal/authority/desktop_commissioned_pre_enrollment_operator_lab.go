//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"sync"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Private local-control lab proof. Admin/auditor identities come from distinct
// externally pinned signing keys, not request-supplied role strings. A fresh
// source session scope and per-principal bounded sequence fence replays. No
// listener or on-wire ACP changes are introduced by this adapter.
type commissionedPreEnrollOperatorCommand struct {
	Scope, Principal [32]byte
	Sequence         uint64
	Op               string
	Owner            [32]byte
	Code             string
	Fingerprint      [32]byte
}
type commissionedPreEnrollmentOperator struct {
	mu                    sync.Mutex
	gate                  *commissionedPreEnrollment
	scope, admin, auditor [32]byte
	sequence              [2]uint64
}

func newCommissionedPreEnrollmentOperator(g *commissionedPreEnrollment, admin, auditor [32]byte) (*commissionedPreEnrollmentOperator, error) {
	if g == nil || admin == ([32]byte{}) || auditor == ([32]byte{}) || admin == auditor {
		return nil, ErrInvalidAuthority
	}
	// Do not reuse a device signing key as an operator key.
	for _, r := range g.rows {
		if r.public == admin || r.public == auditor {
			return nil, ErrBindingMismatch
		}
	}
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	h := sha256.New()
	h.Write([]byte("NBSR-LAB-PRECOMMISSION-OPERATOR-v1\x00" + g.operator + "\x00" + g.profile + "\x00"))
	h.Write(nonce[:])
	h.Write(admin[:])
	h.Write(auditor[:])
	var scope [32]byte
	copy(scope[:], h.Sum(nil))
	return &commissionedPreEnrollmentOperator{gate: g, scope: scope, admin: admin, auditor: auditor}, nil
}
func commissionedPreEnrollOperatorBytes(c commissionedPreEnrollOperatorCommand) ([]byte, error) {
	if c.Scope == ([32]byte{}) || c.Principal == ([32]byte{}) || c.Sequence == 0 || c.Sequence > commissionedAdminMaxCommands {
		return nil, ErrBootstrapUnauthorized
	}
	switch c.Op {
	case "approve":
		if c.Owner == ([32]byte{}) || c.Fingerprint == ([32]byte{}) || len(c.Code) != 8 {
			return nil, ErrBootstrapUnauthorized
		}
		for i := range c.Code {
			if c.Code[i] < '0' || c.Code[i] > '9' {
				return nil, ErrBootstrapUnauthorized
			}
		}
	case "freeze":
		if c.Owner != ([32]byte{}) || c.Fingerprint != ([32]byte{}) || c.Code != "" {
			return nil, ErrBootstrapUnauthorized
		}
	default:
		return nil, ErrBootstrapUnauthorized
	}
	raw, e := json.Marshal(c)
	if e != nil || len(raw) > commissionedAdminMaxLine {
		return nil, ErrInvalidAuthority
	}
	return append([]byte("NBSR-LAB-PRECOMMISSION-OPERATOR-COMMAND-v1\x00"), raw...), nil
}
func (o *commissionedPreEnrollmentOperator) apply(c commissionedPreEnrollOperatorCommand, signature []byte) ([]identity.DeviceIdentity, [][32]byte, error) {
	if o == nil || c.Scope != o.scope || len(signature) != ed25519.SignatureSize {
		return nil, nil, ErrBootstrapUnauthorized
	}
	raw, e := commissionedPreEnrollOperatorBytes(c)
	if e != nil {
		return nil, nil, e
	}
	defer clear(raw)
	ix := -1
	if c.Principal == o.admin {
		ix = 0
	} else if c.Principal == o.auditor {
		ix = 1
	}
	if ix < 0 || !ed25519.Verify(ed25519.PublicKey(c.Principal[:]), raw, signature) {
		return nil, nil, ErrBootstrapUnauthorized
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if c.Sequence != o.sequence[ix]+1 {
		return nil, nil, ErrBootstrapUnauthorized
	}
	o.sequence[ix] = c.Sequence
	if ix != 0 {
		return nil, nil, ErrBootstrapUnauthorized
	}
	if c.Op == "approve" {
		return nil, nil, o.gate.approve("admin", c.Owner, c.Code, c.Fingerprint)
	}
	return o.gate.freeze("admin")
}
