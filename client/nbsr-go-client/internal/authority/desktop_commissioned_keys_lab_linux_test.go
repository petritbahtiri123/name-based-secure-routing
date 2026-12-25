//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCommissionedKeyProvisionWorker(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_KEY_PROVISION_TEST") != "1" {
		t.Skip("explicit provisioning child only")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	pins, err := provisionCommissionedSourceKeys(filepath.Join(root, "keys"))
	if err != nil {
		t.Fatal("protected source provision", err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(pins); err != nil {
		t.Fatal(err)
	}
	os.Exit(0)
}

func provisionSourcePinsChild(t *testing.T, ctx context.Context, exe, root string) commissionedSourcePins {
	t.Helper()
	if err := os.Mkdir(filepath.Join(root, "keys"), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCommissionedKeyProvisionWorker$")
	cmd.Dir = root
	cmd.Env = []string{"NBSR_COMMISSIONED_KEY_PROVISION_TEST=1"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal("separate credential provisioning failed", err)
	}
	var pins commissionedSourcePins
	if err = json.Unmarshal(out, &pins); err != nil {
		t.Fatal("invalid public pins")
	}
	return pins
}

func TestCommissionedProtectedSourceKeys(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("explicit OS protection host only")
	}
	root := idempotencyTestRoot(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pins := provisionSourcePinsChild(t, t.Context(), exe, root)
	dir := filepath.Join(root, "keys")
	keys, err := openCommissionedSourceKeys(dir, pins)
	if err != nil {
		t.Fatal("reopen", err)
	}
	for i, k := range keys {
		if !bytes.Equal(k.Public().(ed25519.PublicKey), pins[i][:]) {
			t.Fatal("pin mismatch")
		}
		raw, e := os.ReadFile(filepath.Join(dir, commissionedSourceKeyNames[i]))
		seed := k.Seed()
		plaintext := bytes.Contains(raw, seed)
		clear(seed)
		clear(k)
		clear(raw)
		if e != nil || plaintext {
			t.Fatal("unprotected seed")
		}
	}
	if _, err = provisionCommissionedSourceKeys(dir); err == nil {
		t.Fatal("duplicate provision")
	}
	wrong := pins
	wrong[4][0] ^= 1
	if _, err = openCommissionedSourceKeys(dir, wrong); err == nil {
		t.Fatal("wrong pin accepted")
	}
	wrong = pins
	wrong[0], wrong[1] = wrong[1], wrong[0]
	if _, err = openCommissionedSourceKeys(dir, wrong); err == nil {
		t.Fatal("swapped pins accepted")
	}
	a, b := filepath.Join(dir, commissionedSourceKeyNames[0]), filepath.Join(dir, commissionedSourceKeyNames[1])
	blob, err := os.ReadFile(a)
	if err != nil {
		t.Fatal(err)
	}
	if err = replaceEnrollmentStateAtomically(b, blob); err != nil {
		t.Fatal(err)
	}
	clear(blob)
	if _, err = openCommissionedSourceKeys(dir, pins); err == nil {
		t.Fatal("swapped role blob accepted")
	}
	if err = os.Remove(a); err != nil {
		t.Fatal(err)
	}
	if _, err = openCommissionedSourceKeys(dir, pins); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err = os.Stat(a); !os.IsNotExist(err) {
		t.Fatal("open recreated key")
	}
}
