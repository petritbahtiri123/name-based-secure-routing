package authority

import (
	"context"
	"errors"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"os"
	"testing"
)

func newFixtureDeviceRuntime(ctx context.Context, cfg HTTPRuntimeConfig, key identity.Signer, fresh FreshnessRequest) (*ClientRuntime, error) {
	o := fixturePKCS11Observation(key, fresh)
	return NewPKCS11HTTPClientRuntime(ctx, cfg, o.Binding, func(context.Context, PKCS11DeviceBinding) (PKCS11DeviceObservation, error) { return o, nil })
}

func TestDeviceRuntimeTwoProcessRestarts(t *testing.T) {
	if os.Args[len(os.Args)-1] == "stage9-reopen-fixture" {
		reopenDeviceFixture(t, func(f deviceRestartFixture) (EnrollmentStateStore, error) {
			return newFileEnrollmentStateStoreForTest(f.Root)
		},
			func(ctx context.Context, cfg HTTPRuntimeConfig, f deviceRestartFixture) (*ClientRuntime, error) {
				key, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x91, 4)
				return newFixtureDeviceRuntime(ctx, cfg, key, f.Fresh)
			})
		return
	}
	ctx := context.Background()
	fixture, server, cfg, fresh := httpRestartFixture(t)
	cfg.Provider.Signer = nil
	key := fixture.requestSigner
	initial, err := newFixtureDeviceRuntime(ctx, cfg, key, fresh)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	if err = initial.StartInitial(ctx, fixture.enrollmentRequest(), fresh); err != nil || !initial.Ready() {
		t.Fatal("initial enrollment", err)
	}
	if err = initial.Close(); err != nil {
		t.Fatal(err)
	}
	root := cfg.EnrollmentStore.(*FileEnrollmentStateStore).paths.Root
	exerciseDeviceRestarts(t, fixture, server, cfg, fresh, root, nil)
}

// The provider decision is simulated. A failed refresh must not reach ACP,
// change the floor, re-enroll, or reuse a previously opened signer.
func TestDeviceRuntimeWithdrawal(t *testing.T) {
	ctx := context.Background()
	fixture, _, cfg, fresh := httpRestartFixture(t)
	key := cfg.Provider.Signer
	cfg.Provider.Signer = nil
	o := fixturePKCS11Observation(key, fresh)
	client, err := NewPKCS11HTTPClientRuntime(ctx, cfg, o.Binding, func(context.Context, PKCS11DeviceBinding) (PKCS11DeviceObservation, error) { return o, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err = client.StartInitial(ctx, fixture.enrollmentRequest(), fresh); err != nil || !client.Ready() {
		t.Fatal("enrollment", err)
	}
	first, err := cfg.Floors.Load(ctx, fresh.SourceOperator, fresh.Profile)
	if err != nil {
		t.Fatal(err)
	}
	fresh.AfterGeneration, fresh.AfterCheckpoint = first.Generation, first.Checkpoint
	before := len(fixture.authority.operations())
	o.Active = false
	if err = client.Refresh(ctx, fresh); !errors.Is(err, ErrUnknownIdentity) || client.Ready() {
		t.Fatal("unavailable key", err)
	}
	if _, err = client.Acquire(ctx, fixture.request); !errors.Is(err, ErrNotReady) {
		t.Fatal("admission remained enabled", err)
	}
	if err = client.StartPersisted(ctx, fresh); !errors.Is(err, ErrUnknownIdentity) || client.Ready() {
		t.Fatal("reused missing key", err)
	}
	after, err := cfg.Floors.Load(ctx, fresh.SourceOperator, fresh.Profile)
	if err != nil || !sameSignedGenerationFloor(first, after) || len(fixture.authority.operations()) != before {
		t.Fatal("unexpected floor change or outbound operation")
	}
	device, found, err := cfg.EnrollmentStore.Load(ctx)
	if err != nil || !found || device != fixture.request.Device {
		t.Fatal("lost enrollment")
	}
}

func TestDeviceStoreOneEnrollmentAcrossHandles(t *testing.T) {
	first, _ := newTestFileEnrollmentStateStore(t)
	second, err := newFileEnrollmentStateStoreForTest(first.paths.Root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	digest := [32]byte{1}
	called := false
	compete := func() (identity.DeviceIdentity, error) { called = true; return runtimeTestIdentity(), nil }
	_, err = first.Initialize(ctx, digest, func() (identity.DeviceIdentity, error) {
		if _, err := second.Initialize(ctx, digest, compete); !errors.Is(err, ErrStorageBusy) {
			t.Fatal("competing enrollment", err)
		}
		return runtimeTestIdentity(), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.Initialize(ctx, digest, compete); !errors.Is(err, ErrTerminalEnrollment) || called {
		t.Fatal("second authorization after commit", err)
	}
}
