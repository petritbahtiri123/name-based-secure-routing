//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopLabProtectedKeyLinuxRoles(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires explicitly authorized user-scoped systemd-creds host")
	}
	root := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	names := []string{"anchor.key", "route.key", "acp.key", "enrollment.key", "tls.key", "transport-proof.key", "gateway-receipt.key"}
	pins := map[[32]byte]bool{}
	for _, name := range names {
		path := filepath.Join(root, name)
		pin, err := NewDesktopLabProtectedKey(path)
		if err != nil || pin == ([32]byte{}) || pins[pin] {
			t.Fatalf("role %s provisioning failed", name)
		}
		pins[pin] = true
		key, err := OpenDesktopLabProtectedKey(path, pin)
		if err != nil || !bytes.Equal(key.Public().(ed25519.PublicKey), pin[:]) {
			t.Fatalf("role %s pin changed", name)
		}
		seed := key.Seed()
		raw, readErr := os.ReadFile(path)
		plaintext := bytes.Contains(raw, seed)
		clear(seed)
		if readErr != nil || plaintext {
			clear(key)
			t.Fatalf("role %s stored plaintext seed", name)
		}
		clear(key)
		if _, err := NewDesktopLabProtectedKey(path); err == nil {
			t.Fatalf("role %s duplicate provisioning accepted", name)
		}
		wrong := pin
		wrong[0] ^= 1
		if _, err := OpenDesktopLabProtectedKey(path, wrong); err == nil {
			t.Fatalf("role %s wrong pin accepted", name)
		}
	}
}

func TestDesktopLabProtectedKeyLinuxFailureClosed(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires explicitly authorized user-scoped systemd-creds host")
	}
	root := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	anchor := filepath.Join(root, "anchor.key")
	pin, err := NewDesktopLabProtectedKey(anchor)
	if err != nil {
		t.Fatal("anchor provision failed")
	}
	protected, err := os.ReadFile(anchor)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(protected)
	route := filepath.Join(root, "route.key")
	if err := writeEnrollmentStateIntegrityBlobAtomically(route, protected); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDesktopLabProtectedKey(route, pin); err == nil {
		t.Fatal("anchor blob accepted for route role")
	}
	mutated := bytes.Clone(protected)
	defer clear(mutated)
	mutated[len(mutated)/2] ^= 1
	if err := replaceEnrollmentStateAtomically(anchor, mutated); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDesktopLabProtectedKey(anchor, pin); err == nil {
		t.Fatal("tampered anchor accepted")
	}
	if err := os.Remove(anchor); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDesktopLabProtectedKey(anchor, pin); err == nil {
		t.Fatal("missing anchor opened")
	}
	if _, err := os.Stat(anchor); !os.IsNotExist(err) {
		t.Fatal("open recreated missing anchor")
	}
	unknown := filepath.Join(root, "unknown.key")
	if _, err := NewDesktopLabProtectedKey(unknown); err == nil {
		t.Fatal("unknown role created")
	}
	if _, err := os.Stat(unknown); !os.IsNotExist(err) {
		t.Fatal("unknown role wrote a file")
	}
}
