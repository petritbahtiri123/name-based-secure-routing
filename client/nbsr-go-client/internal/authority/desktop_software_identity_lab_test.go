//go:build roadmap_fixture && (windows || linux)

package authority

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestDesktopLabSoftwareIdentityExplicitLifecycle(t *testing.T) {
	if runtime.GOOS == "linux" && os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires explicit user-scoped systemd-creds host")
	}
	ctx := t.Context()
	root := filepath.Join(idempotencyTestRoot(t), "owned-device")
	operator, profile := "source.operator", "profile"
	if _, err := OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err == nil {
		t.Fatal("missing root opened")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("open created root")
	}
	provisioned, err := ProvisionDesktopLabSoftwareIdentity(ctx, root, operator, profile)
	if err != nil {
		t.Fatal(err)
	}
	ref := provisioned.Signer.KeyRef()
	if ref.Purpose != identity.PurposeDeviceACPRequest || ref.Generation != 1 {
		t.Fatal("invalid key reference")
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err == nil {
		t.Fatal("unenrolled key opened as enrolled")
	}
	if _, err = ProvisionDesktopLabSoftwareIdentity(ctx, root, operator, profile); err == nil {
		t.Fatal("duplicate provisioning")
	}
	device := runtimeTestIdentity()
	device.SourceOperatorID = operator
	device.SigningKey = ref
	device.CredentialGeneration = ref.Generation
	device.CredentialNotBefore = acpTestNow - 1
	device.CredentialExpiresAt = acpTestNow + 600
	if err = provisioned.Store.Store(ctx, device); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow)
	if err != nil || reopened.Signer.KeyRef() != ref {
		t.Fatal("identity changed", err)
	}
	pub, err := reopened.Signer.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := reopened.Signer.SignPurposeBound(ctx, ref.Purpose, []byte("proof"))
	if err != nil || !ed25519.Verify(pub, appendEnrollmentRequestSignaturePayload([]byte("proof")), sig) {
		t.Fatal("reopened key failed proof", err)
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, "other-profile", acpTestNow); err == nil {
		t.Fatal("wrong profile opened")
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, "other.operator", profile, acpTestNow); err == nil {
		t.Fatal("wrong operator opened")
	}
	keyPath := filepath.Join(root, desktopLabSoftwareKeyFile)
	original, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err = reopened.Signer.SignPurposeBound(ctx, ref.Purpose, []byte("proof")); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatal("missing key signed", err)
	}
	if _, err = ProvisionDesktopLabSoftwareIdentity(ctx, root, operator, profile); err == nil {
		t.Fatal("missing key regenerated")
	}
	if _, err = os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatal("re-created key")
	}
	damaged := bytes.Clone(original)
	damaged[len(damaged)/2] ^= 1
	if err = writeEnrollmentStateIntegrityBlobAtomically(keyPath, damaged); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err == nil {
		t.Fatal("corrupt key opened")
	}
	otherSeed := make([]byte, ed25519.SeedSize)
	if _, err = rand.Read(otherSeed); err != nil {
		t.Fatal(err)
	}
	other, err := encodeDesktopLabSoftwareKey(operator, profile, otherSeed)
	clear(otherSeed)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := protectDesktopLabSoftwareKey(other)
	clear(other)
	if err != nil {
		t.Fatal(err)
	}
	if err = replaceEnrollmentStateAtomically(keyPath, blob); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err == nil {
		t.Fatal("replaced key opened")
	}
	if _, err = reopened.Signer.SignPurposeBound(ctx, ref.Purpose, []byte("proof")); !errors.Is(err, ErrUnknownIdentity) {
		t.Fatal("replaced key signed", err)
	}
	if err = replaceEnrollmentStateAtomically(keyPath, original); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err != nil {
		t.Fatal("restored original test key", err)
	}
	statePath := filepath.Join(root, enrollmentStateFileName)
	state, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	damagedState := bytes.Clone(state)
	damagedState[len(damagedState)/2] ^= 1
	if err = replaceEnrollmentStateAtomically(statePath, damagedState); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err == nil {
		t.Fatal("corrupt enrollment opened")
	}
	if _, err = reopened.Signer.SignPurposeBound(ctx, ref.Purpose, []byte("proof")); err == nil {
		t.Fatal("corrupt enrollment signed")
	}
	if err = os.Remove(statePath); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, acpTestNow); err == nil {
		t.Fatal("missing enrolled state opened")
	}
	if _, err = reopened.Signer.SignPurposeBound(ctx, ref.Purpose, []byte("proof")); err == nil {
		t.Fatal("enrolled state deletion permitted signing")
	}
}
