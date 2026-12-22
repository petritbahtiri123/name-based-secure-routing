//go:build windows && roadmap_fixture

package authority

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Reuse the same desktop controller and HTTP/2 pairing exchange as the GUI
// backend, with a test-owned DPAPI key and enrollment state rather than memory.
// The authority lives in the parent while two new client processes start.
func TestRoadmapDesktopDPAPIPairingAndRestart(t *testing.T) {
	if os.Args[len(os.Args)-1] == "stage9-reopen-fixture" {
		reopenDeviceFixture(t, func(f deviceRestartFixture) (EnrollmentStateStore, error) {
			return newFileEnrollmentStateStoreForTest(f.Root)
		}, func(_ context.Context, cfg HTTPRuntimeConfig, f deviceRestartFixture) (*ClientRuntime, error) {
			opened, err := OpenDesktopLabSoftwareIdentity(context.Background(), f.Root, f.Fresh.SourceOperator, f.Fresh.Profile, acpTestNow)
			if err != nil {
				return nil, err
			}
			cfg.Provider.Signer, cfg.EnrollmentStore = opened.Signer, opened.Store
			return NewHTTPClientRuntime(cfg)
		})
		return
	}
	ctx := t.Context()
	fixture := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "desktop-software.cbor"), nil)
	root := filepath.Join(idempotencyTestRoot(t), "owned-desktop-device")
	provisioned, err := ProvisionDesktopLabSoftwareIdentity(ctx, root, fixture.request.Key.SourceOperator, fixture.request.Key.Profile)
	if err != nil {
		t.Fatal(err)
	}
	ref := provisioned.Signer.KeyRef()
	public, err := provisioned.Signer.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fixture.requestSigner = provisioned.Signer
	fixture.request.Device.SigningKey = ref
	fixture.requestKey.KID, fixture.requestKey.Thumbprint, fixture.requestKey.KeyGeneration = ref.ID, ref.Thumbprint, ref.Generation
	copy(fixture.requestKey.PublicKey[:], public)
	store := provisioned.Store
	fixture, gate, cfg, fresh, server := desktopControllerFixtureWithStore(t, fixture, store)
	controller, err := NewDesktopLabController(cfg, gate.clientCAPool())
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = controller.CompleteEnrollment(ctx); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("unapproved enrollment", err)
	}
	if _, found, err := store.Load(ctx); err != nil || found {
		t.Fatal("unapproved enrollment persisted", err)
	}
	if err = gate.approve(pending.Code, pending.Fingerprint); err != nil {
		t.Fatal(err)
	}
	runtime, device, err := controller.CompleteEnrollment(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if runtime.Ready() || device != fixture.request.Device || device.SigningKey != fixture.requestSigner.KeyRef() {
		t.Fatal("incorrect enrollment or premature readiness")
	}
	if _, err = runtime.Acquire(ctx, fixture.request); !errors.Is(err, ErrNotReady) {
		t.Fatal("approval yielded access", err)
	}
	if err = runtime.StartPersisted(ctx, fresh); err != nil || !runtime.Ready() {
		t.Fatal("freshness", err)
	}
	if err = runtime.Close(); err != nil {
		t.Fatal(err)
	}
	exerciseDeviceRestarts(t, fixture, server, cfg, fresh, root, nil)
	if fixture.enrollment.calls.Load() != 1 {
		t.Fatal("restart repeated enrollment")
	}
	for _, op := range fixture.authority.operations() {
		if op != ACPOperationFreshness {
			t.Fatal("pairing or restart requested a grant")
		}
	}
	t.Log("actual HTTP/2 desktop pairing, mTLS enrollment, DPAPI state and two independent process restarts; no acquisition")
}
