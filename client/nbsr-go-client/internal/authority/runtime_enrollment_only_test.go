package authority

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestClientRuntimeEnrollInitialOnlyRequiresFreshnessForAssignedIdentity(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "desktop-initial-only.cbor"), nil)
	store := NewMemoryEnrollmentStateStore()
	f, _, cfg, fresh := httpRestartWithStore(t, f, store)
	runtime, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if runtime.Ready() {
		t.Fatal("new runtime ready")
	}
	device, err := runtime.EnrollInitialOnly(t.Context(), f.enrollmentRequest())
	if err != nil {
		t.Fatal(err)
	}
	if device.ID != f.request.Device.ID || runtime.Ready() || f.enrollment.calls.Load() != 1 || len(f.authority.operations()) != 0 {
		t.Fatal("initial enrollment must return only the verified identity, no freshness or route")
	}
	stored, found, err := store.Load(t.Context())
	if err != nil || !found || stored != device {
		t.Fatal("verified identity not durably committed to the configured store")
	}
	if _, err = runtime.Acquire(t.Context(), f.request); !errors.Is(err, ErrNotReady) {
		t.Fatal("enrollment alone authorized grant", err)
	}
	// The new client derives its freshness query from the assigned identity.
	fresh.DeviceID, fresh.DeviceGeneration = device.ID, device.CredentialGeneration
	if err = runtime.StartPersisted(t.Context(), fresh); err != nil || !runtime.Ready() {
		t.Fatal("freshness for assigned identity failed", err)
	}
	ops := f.authority.operations()
	if len(ops) != 1 || ops[0] != ACPOperationFreshness || f.enrollment.calls.Load() != 1 {
		t.Fatal("unexpected operation after assigned identity freshness", ops)
	}
	if _, err = runtime.EnrollInitialOnly(t.Context(), f.enrollmentRequest()); !errors.Is(err, ErrTerminalEnrollment) || runtime.Ready() {
		t.Fatal("a second enrollment was not rejected", err)
	}
	if f.enrollment.calls.Load() != 1 {
		t.Fatal("duplicate initial enrollment reached authority")
	}
}

func TestClientRuntimeEnrollInitialOnlyPreservesTerminalFence(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "desktop-initial-fence.cbor"), nil)
	store := NewMemoryEnrollmentStateStore()
	f, _, cfg, _ := httpRestartWithStore(t, f, store)
	// A deployment must only initialize after trusted bootstrap; an ambiguous
	// or denied attempt must not later be retried as a new device.
	f.bootstrap.err = ErrBootstrapUnauthorized
	runtime, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if _, err = runtime.EnrollInitialOnly(t.Context(), f.enrollmentRequest()); err == nil || runtime.Ready() {
		t.Fatal("denied initial enrollment became usable", err)
	}
	f.bootstrap.err = nil
	if _, err = runtime.EnrollInitialOnly(t.Context(), f.enrollmentRequest()); !errors.Is(err, ErrTerminalEnrollment) {
		t.Fatal("terminal initial enrollment fence was lost", err)
	}
	if f.enrollment.calls.Load() != 0 || f.authority.callCount() != 0 {
		t.Fatal("fenced enrollment reached authority")
	}
}
