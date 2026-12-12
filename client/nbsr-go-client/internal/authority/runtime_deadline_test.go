package authority

import (
	"context"
	"errors"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestClientRuntimeReadinessDeadline(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		credential, deadline uint64
	}{
		{"checkpoint", 300, 200}, {"credential", 170, 170},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			device := runtimeTestIdentity()
			device.CredentialExpiresAt = tc.credential
			store := NewMemoryEnrollmentStateStore()
			if err := store.Store(ctx, device); err != nil {
				t.Fatal(err)
			}
			clock := &mutableClock{now: 100}
			gate, err := NewRestartGate(NewMemoryGenerationFloorStore(1024), runtimeCheckpointVerifier{}, clock, noopObserver{})
			if err != nil {
				t.Fatal(err)
			}
			provider := &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: device.SourceOperatorID, Profile: "profile", Evidence: []byte("fresh")}}
			client, err := NewClientRuntime(ClientRuntimeConfig{
				SourceOperator: device.SourceOperatorID, Profile: "profile", EnrollmentStore: store,
				ProviderFactory: func(identity.DeviceIdentity) (AuthorityProvider, error) { return provider, nil },
				RestartGate:     gate, NowUnix: clock.NowUnix,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.StartPersisted(ctx, runtimeFreshnessRequest(device, 100)); err != nil {
				t.Fatal(err)
			}
			req := AcquireRequest{Device: device, Key: AuthorityKey{DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration}}
			clock.set(tc.deadline - 1)
			if !client.Ready() {
				t.Fatal("premature expiry")
			}
			clock.set(tc.deadline)
			if _, err := client.Acquire(ctx, req); !errors.Is(err, ErrNotReady) {
				t.Errorf("acquire at expiry: %v", err)
			}
			if client.Ready() {
				t.Error("ready at expiry")
			}
			if _, err := client.Renew(ctx, RenewRequest{AcquireRequest: req}); !errors.Is(err, ErrNotReady) {
				t.Errorf("renew at expiry: %v", err)
			}
			clock.set(100)
			if client.Ready() {
				t.Error("clock rollback restored readiness")
			}
			if got := provider.operations(); len(got) != 1 || got[0] != "freshness" {
				t.Fatalf("operations: %v", got)
			}
		})
	}
}

// The credential is still valid at 99, but the accepted checkpoint starts at 100.
func TestStage6RestartBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		now, issued, until, generation uint64
		rollback                       bool
	}{
		{"expired", 101, 100, 101, 2, false},
		{"before-issue", 101, 102, 200, 2, false},
		{"stale-generation", 101, 100, 200, 1, false},
		{"clock-before-checkpoint", 99, 100, 200, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			device := runtimeTestIdentity()
			device.CredentialExpiresAt = 300
			store := NewMemoryEnrollmentStateStore()
			if err := store.Store(ctx, device); err != nil {
				t.Fatal(err)
			}
			clock := &mutableClock{now: 100}
			claims := CheckpointClaims{SourceOperator: device.SourceOperatorID, Profile: "profile", Generation: 2, IssuedAt: 100, FreshUntil: 200, Digest: CheckpointDigest{1}}
			verify := runtimeTestFreshnessVerifierFunc(func(context.Context, ProviderFreshness, FreshnessRequest, uint64) (CheckpointClaims, error) {
				return claims, nil
			})
			gate, err := NewRestartGate(NewMemoryGenerationFloorStore(1024), verify, clock, noopObserver{})
			if err != nil {
				t.Fatal(err)
			}
			runtime, err := NewClientRuntime(ClientRuntimeConfig{
				SourceOperator: device.SourceOperatorID, Profile: "profile", EnrollmentStore: store, RestartGate: gate, NowUnix: clock.NowUnix,
				ProviderFactory: func(identity.DeviceIdentity) (AuthorityProvider, error) {
					return &runtimeRecordingProvider{freshness: ProviderFreshness{SourceOperator: device.SourceOperatorID, Profile: "profile", Evidence: []byte("signed-fixture")}}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			fresh := runtimeFreshnessRequest(device, 100)
			if err := runtime.StartPersisted(ctx, fresh); err != nil || !runtime.Ready() {
				t.Fatal("setup", err)
			}
			clock.set(tc.now)
			if tc.rollback {
				if runtime.Ready() {
					t.Error("ready before checkpoint issuance")
				}
				clock.set(101)
				if runtime.Ready() {
					t.Fatal("clock correction restored readiness without validation")
				}
				return
			}
			claims.IssuedAt, claims.FreshUntil, claims.Generation = tc.issued, tc.until, AuthorityGeneration(tc.generation)
			if runtime.Restart(ctx, fresh) == nil || runtime.Ready() {
				t.Fatal("restart accepted invalid checkpoint")
			}
			if _, err := runtime.Identity(); err == nil {
				t.Fatal("identity usable after rejection")
			}
		})
	}
}
