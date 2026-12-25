//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
)

func desktopLabProtectedKeyPurpose(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", ErrStoragePathRejected
	}
	switch filepath.Base(path) {
	case "anchor.key":
		return "nbsr-desktop-anchor-v1", nil
	case "route.key":
		return "nbsr-desktop-route-v1", nil
	case "acp.key":
		return "nbsr-desktop-acp-v1", nil
	case "enrollment.key":
		return "nbsr-desktop-enrollment-v1", nil
	case "tls.key":
		return "nbsr-desktop-tls-v1", nil
	case "transport-proof.key":
		return "nbsr-desktop-transport-proof-v1", nil
	case "retention-anchor.key":
		return "nbsr-desktop-retention-anchor-v1", nil
	case "retention-clock.key":
		return "nbsr-desktop-retention-clock-v1", nil
	case "precommission-admin.key":
		return "nbsr-desktop-precommission-admin-v1", nil
	case "precommission-auditor.key":
		return "nbsr-desktop-precommission-auditor-v1", nil
	case "gateway-receipt.key":
		return "nbsr-desktop-gateway-receipt-v1", nil
	default:
		return "", ErrInvalidAuthority
	}
}

// NewDesktopLabProtectedKey is explicit, create-only, and never uses the
// legacy Linux raw-key fixture. The containing profile must be provisioned first.
func NewDesktopLabProtectedKey(path string) ([32]byte, error) {
	var zero [32]byte
	purpose, err := desktopLabProtectedKeyPurpose(path)
	if err != nil {
		return zero, err
	}
	dir, err := openLinuxEnrollmentDir(filepath.Dir(path))
	if err != nil {
		return zero, err
	}
	_, found, err := linuxEnrollmentEntry(dir, filepath.Base(path))
	dir.Close()
	if err != nil || found {
		return zero, ErrStoragePathRejected
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return zero, err
	}
	defer clear(private)
	seed := private.Seed()
	defer clear(seed)
	blob, err := desktopSystemdCredential(purpose, true, seed)
	if err != nil {
		return zero, err
	}
	defer clear(blob)
	if err := writeEnrollmentStateIntegrityBlobAtomically(path, blob); err != nil {
		return zero, err
	}
	return [32]byte(public), nil
}

// Reopen requires the independently retained public pin and the exact role.
func OpenDesktopLabProtectedKey(path string, pin [32]byte) (ed25519.PrivateKey, error) {
	purpose, err := desktopLabProtectedKeyPurpose(path)
	if err != nil || pin == ([32]byte{}) {
		return nil, ErrInvalidAuthority
	}
	blob, found, err := readEnrollmentStateBlob(path)
	if err != nil || !found {
		return nil, ErrStoragePathRejected
	}
	defer clear(blob)
	seed, err := desktopSystemdCredential(purpose, false, blob)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, ErrInvalidAuthority
	}
	key := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), pin[:]) {
		clear(key)
		return nil, ErrBindingMismatch
	}
	return key, nil
}
