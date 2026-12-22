//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"crypto/rand"
	"os"
	"testing"
)

func TestDesktopLabSoftwareIdentityLinuxPurposeSeparation(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires explicit user-scoped systemd-creds host")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal("synthetic randomness unavailable")
	}
	defer clear(raw)
	device, err := protectDesktopLabSoftwareKey(raw)
	if err != nil {
		t.Fatal("device protection failed")
	}
	defer clear(device)
	integrity, err := protectEnrollmentStateIntegrityBlob(raw)
	if err != nil {
		t.Fatal("integrity protection failed")
	}
	defer clear(integrity)
	decoded, err := unprotectDesktopLabSoftwareKey(device)
	if err != nil || !bytes.Equal(decoded, raw) {
		t.Fatal("device roundtrip failed")
	}
	defer clear(decoded)
	if _, err := unprotectEnrollmentStateIntegrityBlob(device); err == nil {
		t.Fatal("device blob accepted as integrity material")
	}
	if _, err := unprotectDesktopLabSoftwareKey(integrity); err == nil {
		t.Fatal("integrity blob accepted as device seed")
	}
}
