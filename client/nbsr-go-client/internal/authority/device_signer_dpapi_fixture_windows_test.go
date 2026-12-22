//go:build windows

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

const dpapiDeviceFixtureFile = "device-fixture.dpapi"

// This lab-only lookup reuses the same Windows DPAPI and ACL primitives as
// enrollment storage. It is software key custody, NOT a PKCS#11 or TPM claim.
// It never generates a replacement key on lookup.
func dpapiDeviceFixtureSigner(root, operator, profile string, ref identity.KeyRef) identity.Signer {
	return &deviceSigner{operator, profile, ref, func(ctx context.Context, scope, p string, requested identity.KeyRef) (identity.Signer, error) {
		if ctx.Err() != nil || scope != operator || p != profile || requested != ref {
			return nil, ErrBindingMismatch
		}
		path := filepath.Join(root, dpapiDeviceFixtureFile)
		blob, found, err := readEnrollmentStateBlob(path)
		if err != nil || !found {
			return nil, ErrUnknownIdentity
		}
		raw, err := unprotectEnrollmentStateIntegrityBlob(blob)
		if err != nil {
			return nil, ErrUnknownIdentity
		}
		defer clear(raw)
		// Store a seed rather than the expanded key so the public key is
		// always derived from its private material, not trusted file metadata.
		if len(raw) != ed25519.SeedSize {
			return nil, ErrUnknownIdentity
		}
		private := ed25519.NewKeyFromSeed(raw)
		defer clear(private)
		return identity.NewMemorySigner(ref, private)
	}}
}

func TestDPAPIDeviceSoftwareKeyAcrossProcesses(t *testing.T) {
	if os.Args[len(os.Args)-1] == "stage9-reopen-fixture" {
		reopenDeviceFixture(t, func(f deviceRestartFixture) (EnrollmentStateStore, error) {
			return newFileEnrollmentStateStoreForTest(f.Root)
		}, func(_ context.Context, cfg HTTPRuntimeConfig, f deviceRestartFixture) (*ClientRuntime, error) {
			cfg.Provider.Signer = dpapiDeviceFixtureSigner(f.Root, f.Fresh.SourceOperator, f.Fresh.Profile, f.Device.SigningKey)
			return NewHTTPClientRuntime(cfg)
		})
		return
	}
	ctx := t.Context()
	fixture, store, root, protected := newDPAPIDeviceFixture(t)
	path := filepath.Join(root, dpapiDeviceFixtureFile)
	fixture, server, cfg, fresh := httpRestartWithStore(t, fixture, store)
	client, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.StartInitial(ctx, fixture.enrollmentRequest(), fresh); err != nil || !client.Ready() {
		t.Fatal("initial enrollment", err)
	}
	if _, err = client.Acquire(ctx, fixture.request); err != nil {
		t.Fatal("initial acquire", err)
	}
	if err = client.Close(); err != nil {
		t.Fatal(err)
	}
	exerciseDeviceRestarts(t, fixture, server, cfg, fresh, root, nil)

	// Preserve the original protected blob; exercise actual child processes
	// with the enrolled state's immutable key reference still present.
	input := makeDeviceRestartFixture(t, fixture, server, fresh, root, nil)
	input.Floor, err = cfg.Floors.Load(ctx, fresh.SourceOperator, fresh.Profile)
	if err != nil {
		t.Fatal(err)
	}
	input.RejectStartup = true
	deny := func(label string) {
		t.Helper()
		input.Sequence++
		before := len(fixture.authority.operations())
		output := runDeviceRestartWorker(t, input)
		if !strings.HasPrefix(string(output), "denied\n") && !strings.HasPrefix(string(output), "denied\r\n") {
			t.Fatalf("%s did not emit denial: %s", label, output)
		}
		if len(fixture.authority.operations()) != before {
			t.Fatalf("%s reached authority decision", label)
		}
		t.Log(label + ": fresh process denied; no acquire or authority decision")
	}
	input.Sequence = 10
	// Delete only the fixture's own key. Loading the enrollment must not create it.
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	deny("missing device key")
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("missing key was recreated")
	}
	damaged := append([]byte(nil), protected...)
	damaged[len(damaged)/2] ^= 1
	if err = writeEnrollmentStateIntegrityBlobAtomically(path, damaged); err != nil {
		t.Fatal(err)
	}
	deny("corrupted DPAPI blob")
	_, replacement, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacementSeed := replacement.Seed()
	other, err := protectEnrollmentStateIntegrityBlob(replacementSeed)
	clear(replacementSeed)
	clear(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err = replaceEnrollmentStateAtomically(path, other); err != nil {
		t.Fatal(err)
	}
	deny("valid DPAPI blob with substituted key")
	if err = replaceEnrollmentStateAtomically(path, protected); err != nil {
		t.Fatal(err)
	}
	server.Close()
	deny("authority unavailable with correct key")
	t.Log("same DPAPI-protected random client identity survived two fresh processes; each required new authority freshness")
}

func newDPAPIDeviceFixture(t *testing.T) (*sourceOperatorRuntimeFixture, *FileEnrollmentStateStore, string, []byte) {
	t.Helper()
	root := trustedEnrollmentTestRoot(t)
	store, err := newFileEnrollmentStateStoreForTest(root)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "idempotency.cbor"), nil)
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := private.Seed()
	protected, err := protectEnrollmentStateIntegrityBlob(seed)
	if err != nil || bytes.Contains(protected, seed) {
		t.Fatal("key at-rest protection failed", err)
	}
	clear(seed)
	clear(private)
	path := filepath.Join(root, dpapiDeviceFixtureFile)
	if err = writeEnrollmentStateIntegrityBlobAtomically(path, protected); err != nil {
		t.Fatal(err)
	}
	ref := identity.KeyRef{ID: sha256.Sum256(pub), Thumbprint: sha256.Sum256(pub), Purpose: identity.PurposeDeviceACPRequest, Generation: fixture.requestSigner.KeyRef().Generation}
	fixture.requestSigner = dpapiDeviceFixtureSigner(root, fixture.request.Key.SourceOperator, fixture.request.Key.Profile, ref)
	fixture.request.Device.SigningKey = ref
	fixture.requestKey.KID, fixture.requestKey.Thumbprint = ref.ID, ref.Thumbprint
	copy(fixture.requestKey.PublicKey[:], pub)
	return fixture, store, root, protected
}
