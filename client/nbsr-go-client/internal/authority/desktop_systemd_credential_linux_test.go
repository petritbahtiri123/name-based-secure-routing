//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"crypto/rand"
	"os"
	"testing"
)

// This explicit synthetic host-capability test never loads NBSR identity material.
func TestDesktopSystemdCredentialNativeSynthetic(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires an explicitly authorized user-scoped systemd-creds host")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal("synthetic randomness unavailable")
	}
	defer clear(raw)
	const purpose = "nbsr-desktop-device-seed-v1"
	encrypted, err := desktopSystemdCredential(purpose, true, raw)
	if err != nil || bytes.Equal(encrypted, raw) {
		t.Fatal("named encryption failed")
	}
	defer clear(encrypted)
	decoded, err := desktopSystemdCredential(purpose, false, encrypted)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatal("named decryption failed")
	}
	defer clear(decoded)
	if _, err := desktopSystemdCredential("nbsr-desktop-transport-proof-v1", false, encrypted); err == nil {
		t.Fatal("wrong purpose accepted")
	}
	mutated := bytes.Clone(encrypted)
	defer clear(mutated)
	mutated[len(mutated)/2] ^= 1
	if _, err := desktopSystemdCredential(purpose, false, mutated); err == nil {
		t.Fatal("tampered credential accepted")
	}
}
