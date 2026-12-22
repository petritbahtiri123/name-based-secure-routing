//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestDesktopPolicyStoreAnchoredRestart(t *testing.T) {
	ctx := t.Context()
	deviceSigner, devicePub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x91, 4)
	route := validACPRequest(deviceSigner.KeyRef())
	device := route.Device
	device.CredentialGeneration = device.SigningKey.Generation
	route.Device = identity.DeviceIdentity{}
	route.Key.DeviceID = [32]byte{}
	route.Key.DeviceGeneration = 0
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "desktop-state"), filepath.Join(root, "desktop-anchor")
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err == nil {
		t.Fatal("unprovisioned authority opened")
	}
	store, initial, err := provisionDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key)
	if err != nil {
		t.Fatal(err)
	}
	if initial.Revision != 1 || initial.Phase != desktopPolicyUnregistered {
		t.Fatal("invalid initial state", initial.Revision, initial.Phase)
	}
	if _, _, err = provisionDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err == nil {
		t.Fatal("duplicate provisioning")
	}
	enrolled := initial
	enrolled.Phase = desktopPolicyEnrolled
	enrolled.Device = device
	enrolled.PublicKey = devicePub
	invalid := enrolled
	invalid.PublicKey[0] ^= 1
	if _, err = store.advance(ctx, initial, invalid); err == nil {
		t.Fatal("wrong registered key accepted")
	}
	enrolled, err = store.advance(ctx, initial, enrolled)
	if err != nil || enrolled.Revision != 2 {
		t.Fatal("enrollment persistence", err)
	}
	previousBytes, err := os.ReadFile(store.statePath)
	if err != nil {
		t.Fatal(err)
	}
	allowed := enrolled
	allowed.Phase = desktopPolicyAllowed
	allowed, err = store.advance(ctx, enrolled, allowed)
	if err != nil || allowed.Revision != 3 {
		t.Fatal("explicit grant", err)
	}
	if _, err = store.advance(ctx, enrolled, allowed); err == nil {
		t.Fatal("stale transition accepted")
	}
	// Restart before issuance withdraws the unspent approval, not a new grant.
	store, restored, err := openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key)
	if err != nil || restored.Phase != desktopPolicyEnrolled || restored.Revision != 4 || restored.Device != device || restored.PublicKey != devicePub {
		t.Fatal("restored approval or changed device", restored.Phase, restored.Revision, err)
	}
	allowed = restored
	allowed.Phase = desktopPolicyAllowed
	allowed, err = store.advance(ctx, restored, allowed)
	if err != nil {
		t.Fatal(err)
	}
	issued := allowed
	issued.Phase = desktopPolicyIssued
	issued.GrantDigest = [32]byte{0x99}
	issued, err = store.advance(ctx, allowed, issued)
	if err != nil {
		t.Fatal(err)
	}
	store, restored, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key)
	if err != nil || restored.Phase != desktopPolicyRevoking || restored.GrantDigest != issued.GrantDigest || restored.Revision != issued.Revision+1 {
		t.Fatal("reopened prior issued grant", restored.Phase, err)
	}
	revoked := restored
	revoked.Phase = desktopPolicyRevoked
	revoked, err = store.advance(ctx, restored, revoked)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err != nil {
		t.Fatal("revoked state reopen", err)
	}
	if _, err = store.advance(ctx, revoked, allowed); err == nil {
		t.Fatal("revoked state restored permissions")
	}
	latestBytes, err := os.ReadFile(store.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeIdempotencySnapshot(store.statePath, previousBytes); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err == nil {
		t.Fatal("snapshot-only rollback admitted")
	}
	if err = writeIdempotencySnapshot(store.statePath, latestBytes); err != nil {
		t.Fatal(err)
	}
	invalidRoute := route
	invalidRoute.Intent.ServiceIdentity = "another.service"
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, invalidRoute, [32]byte(pub), key); err == nil {
		t.Fatal("different service binding accepted")
	}
	anchorBytes, err := os.ReadFile(store.floor.path)
	if err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), anchorBytes...)
	damaged[len(damaged)/2] ^= 1
	if err = writeIdempotencySnapshot(store.floor.path, damaged); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err == nil {
		t.Fatal("corrupt signed anchor accepted")
	}
	if err = writeIdempotencySnapshot(store.floor.path, anchorBytes); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(store.statePath); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err == nil {
		t.Fatal("missing snapshot accepted")
	}
	if err = writeIdempotencySnapshot(store.statePath, latestBytes); err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(otherKey)
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), otherKey); err == nil {
		t.Fatal("substituted anchor signer accepted")
	}
	if err = os.Remove(store.floor.path); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key); err == nil {
		t.Fatal("missing independent anchor accepted")
	}
	t.Log("durable enrollment key retained; old approvals withdrawn, issued grant remains pending revoke, stale snapshot and anchor loss denied")
}

func TestDesktopPolicyStorePreAcquireRevoke(t *testing.T) {
	ctx := context.Background()
	signer, public, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x91, 4)
	route := validACPRequest(signer.KeyRef())
	device := route.Device
	device.CredentialGeneration = device.SigningKey.Generation
	route.Device = identity.DeviceIdentity{}
	route.Key.DeviceID = [32]byte{}
	route.Key.DeviceGeneration = 0
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	store, state, err := provisionDesktopPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pub), key)
	if err != nil {
		t.Fatal(err)
	}
	next := state
	next.Phase = desktopPolicyEnrolled
	next.Device = device
	next.PublicKey = public
	state, err = store.advance(ctx, state, next)
	if err != nil {
		t.Fatal(err)
	}
	next = state
	next.Phase = desktopPolicyAllowed
	state, err = store.advance(ctx, state, next)
	if err != nil {
		t.Fatal(err)
	}
	next = state
	next.Phase = desktopPolicyRevoked
	state, err = store.advance(ctx, state, next)
	if err != nil || state.GrantDigest != ([32]byte{}) {
		t.Fatal("pre-acquire revoke", err)
	}
	next = state
	next.Phase = desktopPolicyIssued
	next.GrantDigest = [32]byte{1}
	if _, err = store.advance(ctx, state, next); err == nil {
		t.Fatal("issued after pre-acquire revocation")
	}
}
