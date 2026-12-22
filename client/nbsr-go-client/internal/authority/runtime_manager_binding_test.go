package authority

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// The route manager must share the same enrolled runtime's verified freshness,
// rather than creating a second independent provider from raw credentials.
func TestRuntimeManagerCannotOutliveVerifiedRuntime(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "runtime-manager.cbor"), nil)
	f, _, cfg, request := httpRestartWithStore(t, f, NewMemoryEnrollmentStateStore())
	r, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var provider AuthorityProvider = r
	m, err := NewManager(validLimits(), runtimeClock(f.now.Load), provider, &Verifier{}, cfg.Checkpoints, NewMemoryGenerationFloorStore(1024), noopObserver{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err = provider.Freshness(t.Context(), request); !errors.Is(err, ErrNotReady) {
		t.Fatal("freshness before enrollment", err)
	}
	d, err := r.EnrollInitialOnly(t.Context(), f.enrollmentRequest())
	if err != nil {
		t.Fatal(err)
	}
	request.DeviceID, request.DeviceGeneration = d.ID, d.CredentialGeneration
	if _, err = provider.Freshness(t.Context(), request); !errors.Is(err, ErrNotReady) {
		t.Fatal("freshness before activation", err)
	}
	if err = r.StartPersisted(t.Context(), request); err != nil {
		t.Fatal(err)
	}
	evidence, err := provider.Freshness(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.PublishFreshness(t.Context(), request, evidence); err != nil {
		t.Fatal(err)
	}
	if _, err = m.CaptureGeneration(); err != nil {
		t.Fatal("manager cannot use matching runtime", err)
	}
	forged := request
	forged.DeviceID[0] ^= 1
	if _, err = m.PublishFreshness(t.Context(), forged, evidence); !errors.Is(err, ErrBindingMismatch) {
		t.Fatal("foreign freshness accepted", err)
	}
	if _, err = provider.Freshness(t.Context(), forged); !errors.Is(err, ErrBindingMismatch) {
		t.Fatal("wrong runtime identity accepted", err)
	}
	if r.Ready() {
		t.Fatal("bad refresh left runtime ready")
	}
	if _, err = m.CaptureGeneration(); err == nil {
		t.Fatal("manager still gives authority after runtime failed closed")
	}
	if _, err = m.Acquire(t.Context(), f.request); err == nil {
		t.Fatal("manager issued grant on stale runtime")
	}
	if _, err = m.PublishFreshness(t.Context(), request, evidence); err == nil {
		t.Fatal("stale evidence reactivated manager")
	}
}

func TestRuntimeManagerDeniesWhileRefreshIsInFlight(t *testing.T) {
	var blocking atomic.Bool
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "runtime-manager-refresh.cbor"), func(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
		if blocking.Load() && req.Operation() == ACPOperationFreshness {
			entered <- struct{}{}
			select {
			case <-ctx.Done():
				return ACPDecision{}, ctx.Err()
			case <-release:
			}
		}
		return testSuccessACPDecision(req), nil
	})
	f, _, cfg, fresh := httpRestartWithStore(t, f, NewMemoryEnrollmentStateStore())
	r, err := NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer close(release)
	if err = r.StartInitial(t.Context(), f.enrollmentRequest(), fresh); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(validLimits(), runtimeClock(f.now.Load), r, &Verifier{}, cfg.Checkpoints, NewMemoryGenerationFloorStore(1024), noopObserver{})
	if err != nil {
		t.Fatal(err)
	}
	// Do not defer Manager.Close ahead of releasing an in-flight refresh.
	evidence, err := r.Freshness(t.Context(), fresh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.PublishFreshness(t.Context(), fresh, evidence); err != nil {
		t.Fatal(err)
	}
	blocking.Store(true)
	finished := make(chan error, 1)
	go func() { _, e := r.Freshness(t.Context(), fresh); finished <- e }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not reach authority")
	}
	result := make(chan error, 1)
	go func() { _, e := m.CaptureGeneration(); result <- e }()
	select {
	case e := <-result:
		if !errors.Is(e, ErrNotReady) {
			t.Fatal("manager allowed during refresh", e)
		}
	case <-time.After(time.Second):
		t.Fatal("manager blocked on authority I/O")
	}
	// Release once with a buffered channel send; the deferred close handles errors.
	release <- struct{}{}
	select {
	case e := <-finished:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("refresh did not finish")
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
}
