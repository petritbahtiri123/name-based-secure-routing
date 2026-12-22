//go:build !windows && roadmap_fixture

package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// The pre-existing non-Windows synthetic lab stays ephemeral. This is not a
// fallback for a protected profile; callers must select that explicitly.
func newDesktopControlIdentity(_, _, _ string) (desktopControlIdentity, error) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return desktopControlIdentity{}, err
	}
	defer clear(private)
	digest := sha256.Sum256(pub)
	signer, err := identity.NewMemorySigner(identity.KeyRef{ID: digest, Thumbprint: digest, Purpose: identity.PurposeDeviceACPRequest, Generation: 1}, private)
	if err != nil {
		return desktopControlIdentity{}, err
	}
	return desktopControlIdentity{signer: signer, store: authority.NewMemoryEnrollmentStateStore()}, nil
}

// The non-Windows fixture is explicitly ephemeral and is not a protected profile.
func newDesktopControlProof(_ string) (*TSProofOwner, func() error, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	defer clear(priv)
	owner, err := NewTSProofOwner(priv, 2)
	return owner, nil, err
}
