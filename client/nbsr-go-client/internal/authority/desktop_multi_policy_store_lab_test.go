//go:build roadmap_fixture

package authority

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func multiPolicyFixture(t *testing.T, seed byte) (AcquireRequest, identity.DeviceIdentity, [32]byte) {
	t.Helper()
	signer, pub, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, seed, 4)
	route := validACPRequest(signer.KeyRef())
	device := route.Device
	device.ID = bytes32ForSeed(seed)
	device.CredentialGeneration = device.SigningKey.Generation
	route.Device = identity.DeviceIdentity{}
	route.Key.DeviceID = [32]byte{}
	route.Key.DeviceGeneration = 0
	return route, device, pub
}

func TestDesktopPolicyStoreMultiRestartAndCompaction(t *testing.T) {
	ctx := t.Context()
	route, a, ap := multiPolicyFixture(t, 0x31)
	_, b, bp := multiPolicyFixture(t, 0x32)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "multi-state"), filepath.Join(root, "multi-anchor")
	now := uint64(acpTestNow)
	store, state, err := provisionDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, b, bp)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.grant(ctx, state.Revision, now, a.ID, desktopMaxEntitlementSeconds)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.grant(ctx, state.Revision, now, b.ID, desktopMaxEntitlementSeconds)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := os.ReadFile(store.statePath)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.revoke(ctx, state.Revision, now, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 320; i++ {
		state, err = store.observe(ctx, now+i)
		if err != nil {
			t.Fatalf("observe %d: %v", i, err)
		}
	}
	if state.Revision <= 256 || len(state.Rows) != 2 {
		t.Fatal("bounded snapshot did not cross 256 revisions")
	}
	if err = assertMultiPolicyFileBound(stateDir, anchorDir); err != nil {
		t.Fatal(err)
	}
	reopened, snapshot, err := openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now+320)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Revision != state.Revision || snapshot.Rows[0].Phase != desktopPolicyRevoked || snapshot.Rows[1].Phase != desktopPolicyAllowed || snapshot.Rows[1].EntitlementUntil != now+desktopMaxEntitlementSeconds {
		t.Fatal("restart changed selected policy")
	}
	aAllowed, err := reopened.authorizeIntent(ctx, now+320, a)
	if err != nil || aAllowed {
		t.Fatal("revoked device resurrected", err)
	}
	bAllowed, err := reopened.authorizeIntent(ctx, now+320, b)
	if err != nil || !bAllowed {
		t.Fatal("sibling policy lost", err)
	}
	if _, err = reopened.grant(ctx, state.Revision, now+320, a.ID, 60); err == nil {
		t.Fatal("terminal revoked device granted")
	}
	latest, err := os.ReadFile(store.statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err = writeIdempotencySnapshot(store.statePath, previous); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now+320); err == nil {
		t.Fatal("stale snapshot allowed after restart")
	}
	if err = writeIdempotencySnapshot(store.statePath, latest); err != nil {
		t.Fatal(err)
	}
	invalid := route
	invalid.Intent.ServiceIdentity = "different.service"
	if _, _, err = openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, invalid, [32]byte(pub), key, now+320); err == nil {
		t.Fatal("cross-service policy reused")
	}
	if err = os.Remove(store.floor.path); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now+320); err == nil {
		t.Fatal("missing anchor reopened")
	}
	t.Log("320 bounded durable observations, revoked identity retained, unaffected entitlement preserved; stale snapshot/key scope/missing anchor denied")
}

func assertMultiPolicyFileBound(state, anchor string) error {
	for _, dir := range []string{state, anchor} {
		files, e := os.ReadDir(dir)
		if e != nil {
			return e
		}
		if len(files) > 2 {
			return ErrFloorInvalid
		}
		for _, file := range files {
			info, e := file.Info()
			if e != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
				return ErrFloorInvalid
			}
		}
	}
	return nil
}

func TestDesktopPolicyStoreMultiExpiryAndRollback(t *testing.T) {
	ctx := t.Context()
	route, a, ap := multiPolicyFixture(t, 0x41)
	_, b, bp := multiPolicyFixture(t, 0x42)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	sd, ad := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	now := uint64(acpTestNow)
	store, state, err := provisionDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, b, bp)
	if err != nil {
		t.Fatal(err)
	}
	stale := state.Revision
	state, err = store.grant(ctx, state.Revision, now, a.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.grant(ctx, stale, now, b.ID, 60); err == nil {
		t.Fatal("stale global revision accepted")
	}
	state, err = store.grant(ctx, state.Revision, now, b.ID, 60)
	if err != nil {
		t.Fatal(err)
	}
	if allowed, e := store.authorizeIntent(ctx, now+1, a); e != nil || allowed {
		t.Fatal("exact expiry admitted", e)
	}
	if allowed, e := store.authorizeIntent(ctx, now+1, b); e != nil || !allowed {
		t.Fatal("unaffected entitlement denied", e)
	}
	if allowed, e := store.authorizeIntent(ctx, now, b); e == nil || allowed {
		t.Fatal("rollback allowed", e)
	}
	if _, _, e := openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now+2); e == nil {
		t.Fatal("clock rollback latch cleared by restart")
	}
}

func TestDesktopPolicyStoreMultiDeviceBound(t *testing.T) {
	ctx := t.Context()
	route, _, _ := multiPolicyFixture(t, 0x51)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	now := uint64(acpTestNow)
	store, state, err := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := byte(1); i <= 32; i++ {
		_, device, pk := multiPolicyFixture(t, i)
		state, err = store.enroll(ctx, state.Revision, now, device, pk)
		if err != nil {
			t.Fatal(i, err)
		}
		if i == 1 {
			duplicate := device
			duplicate.ID = bytes32ForSeed(0x70)
			if _, err = store.enroll(ctx, state.Revision, now, duplicate, pk); err == nil {
				t.Fatal("duplicate proof identity accepted")
			}
		}
	}
	_, device, pk := multiPolicyFixture(t, 33)
	if _, err = store.enroll(ctx, state.Revision, now, device, pk); err == nil {
		t.Fatal("33rd device accepted")
	}
}

func TestDesktopPolicyStoreMultiIssuedRestartWithdrawsWithoutClaimingGatewayAck(t *testing.T) {
	ctx := t.Context()
	route, a, ap := multiPolicyFixture(t, 0x61)
	_, b, bp := multiPolicyFixture(t, 0x62)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	sd, ad := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	now := uint64(acpTestNow)
	store, state, err := provisionDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, b, bp)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []identity.DeviceIdentity{a, b} {
		state, err = store.grant(ctx, state.Revision, now, d.ID, desktopMaxEntitlementSeconds)
		if err != nil {
			t.Fatal(err)
		}
	}
	digestA, digestB := [32]byte{0x71}, [32]byte{0x72}
	if _, err = store.recordIssued(ctx, state.Revision, now, a.ID, digestA, now+desktopMaxEntitlementSeconds+1); err == nil {
		t.Fatal("issued past entitlement")
	}
	if _, err = store.recordIssued(ctx, state.Revision, now, a.ID, digestA, now+181); err == nil {
		t.Fatal("administrative permission allowed an oversized short grant")
	}
	state, err = store.recordIssued(ctx, state.Revision, now, a.ID, digestA, now+30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.recordIssued(ctx, state.Revision, now, b.ID, digestA, now+30); err == nil {
		t.Fatal("digest reused for sibling")
	}
	state, err = store.recordIssued(ctx, state.Revision, now, b.ID, digestB, now+40)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.revoke(ctx, state.Revision, now, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state.Rows[0].Phase != desktopPolicyRevoking || !state.Rows[0].RevokeIntent || state.Rows[1].Phase != desktopPolicyIssued {
		t.Fatal("selective withdrawal not retained")
	}
	_, reopened, err := openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now+1)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Rows[0].Phase != desktopPolicyRevoking || !reopened.Rows[0].RevokeIntent || reopened.Rows[0].GrantDigest != digestA || reopened.Rows[1].Phase != desktopPolicyRevoking || reopened.Rows[1].RevokeIntent || reopened.Rows[1].GrantDigest != digestB || reopened.Rows[1].EntitlementUntil != now+desktopMaxEntitlementSeconds {
		t.Fatal("restart fabricated acknowledgment, lost digest or changed administrative intent")
	}
	for _, d := range []identity.DeviceIdentity{a, b} {
		if ok, e := store.authorizeIntent(ctx, now+1, d); e != nil || ok {
			t.Fatal("pending old grant allowed fresh issue", e)
		}
		if _, err = store.grant(ctx, reopened.Revision, now+1, d.ID, 60); err == nil {
			t.Fatal("pending withdrawal restored access")
		}
	}
	if _, err = store.confirmWithdrawal(ctx, reopened.Revision, now+1, b.ID, digestB); err == nil {
		t.Fatal("unexpired previous grant restored intent")
	}
	_, late, err := openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now+60)
	if err != nil || late.Rows[0].GrantDigest != digestA || late.Rows[1].GrantDigest != digestB || late.Rows[0].Phase != desktopPolicyRevoking || late.Rows[1].Phase != desktopPolicyRevoking {
		t.Fatal("local time substituted for gateway acknowledgement", err)
	}
	// Only the owned gateway callback may supply a verified confirmation.
	// This unit test exercises the durable exact-target transition, not a real gateway receipt.
	if _, err = store.confirmWithdrawal(ctx, late.Revision, now+60, a.ID, digestB); err == nil {
		t.Fatal("sibling digest confirmed")
	}
	confirmed, err := store.confirmWithdrawal(ctx, late.Revision, now+60, a.ID, digestA)
	if err != nil || confirmed.Rows[0].Phase != desktopPolicyRevoked || confirmed.Rows[0].GrantDigest != digestA || confirmed.Rows[1].Phase != desktopPolicyRevoking {
		t.Fatal("exact confirmed revoke not isolated", err)
	}
	restored, err := store.confirmWithdrawal(ctx, confirmed.Revision, now+60, b.ID, digestB)
	if err != nil || restored.Rows[1].Phase != desktopPolicyAllowed || restored.Rows[1].GrantDigest != ([32]byte{}) || restored.Rows[1].EntitlementUntil != now+desktopMaxEntitlementSeconds {
		t.Fatal("restart withdrawal did not retain unexpired intent", err)
	}
	if ok, e := store.authorizeIntent(ctx, now+60, a); e != nil || ok {
		t.Fatal("confirmed revoked returned", e)
	}
	if ok, e := store.authorizeIntent(ctx, now+60, b); e != nil || !ok {
		t.Fatal("unaffected intent not retained after trusted callback", e)
	}
}

func TestDesktopPolicyStoreMultiConcurrentAndPartialCommit(t *testing.T) {
	ctx := t.Context()
	route, a, ap := multiPolicyFixture(t, 0x71)
	_, b, bp := multiPolicyFixture(t, 0x72)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	sd, ad := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	now := uint64(acpTestNow)
	store, state, err := provisionDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, b, bp)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	beforeAnchor, err := os.ReadFile(store.floor.path)
	if err != nil {
		t.Fatal(err)
	}
	answers := make(chan error, 2)
	var wg sync.WaitGroup
	for i, s := range []*desktopMultiPolicyStore{store, second} {
		id := []identity.DeviceIdentity{a, b}[i].ID
		wg.Add(1)
		go func() { defer wg.Done(); _, err := s.grant(ctx, state.Revision, now, id, 60); answers <- err }()
	}
	wg.Wait()
	close(answers)
	successes := 0
	for err := range answers {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("global compare-and-swap admitted conflicting writers", successes)
	}
	current, err := store.observe(ctx, now)
	if err != nil || current.Revision != state.Revision+1 {
		t.Fatal("unexpected durable revision", err)
	}
	granted := 0
	for _, row := range current.Rows {
		if row.Phase == desktopPolicyAllowed {
			granted++
		}
	}
	if granted != 1 {
		t.Fatal("sibling state overwritten by stale writer")
	}
	afterAnchor, err := os.ReadFile(store.floor.path)
	if err != nil {
		t.Fatal(err)
	}
	// Crash between the two atomic replacements leaves new policy and old
	// independent anchor. Never accept such a partial commit as permission.
	if err = writeIdempotencySnapshot(store.floor.path, beforeAnchor); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now); err == nil {
		t.Fatal("partial commit accepted")
	}
	if err = writeIdempotencySnapshot(store.floor.path, afterAnchor); err != nil {
		t.Fatal(err)
	}
	if _, _, err = openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now); err != nil {
		t.Fatal("verified pair could not reopen", err)
	}
}

func TestDesktopPolicyStoreMultiAuthenticatedACPIdentity(t *testing.T) {
	ctx := t.Context()
	route, a, ap := multiPolicyFixture(t, 0x71)
	_, b, bp := multiPolicyFixture(t, 0x72)
	as, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x71, 4)
	bs, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x72, 4)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	now := uint64(acpTestNow)
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	store, state, err := provisionDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, b, bp)
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(device identity.DeviceIdentity, signer identity.Signer) SignedACPRequest {
		t.Helper()
		req := validACPRequest(signer.KeyRef())
		req.Device, req.Key.DeviceID, req.Key.DeviceGeneration = device, device.ID, device.CredentialGeneration
		signed, err := SignACPAcquireRequest(ctx, req, signer, now)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	verify := func(signed SignedACPRequest, expected identity.DeviceIdentity) {
		t.Helper()
		envelope, err := inspectACPEnvelope(ctx, signed.Body(), store, now)
		if err != nil {
			t.Fatal("registered key not resolved", err)
		}
		if err = authenticateInspectedACPEnvelope(envelope); err != nil {
			t.Fatal(err)
		}
		req, status := verifyAuthenticatedACPEnvelope(envelope, route.Key.SourceOperator, route.Key.Profile, now)
		if status != "" || req.DeviceID() != expected.ID || req.DeviceGeneration() != expected.CredentialGeneration {
			t.Fatalf("wrong authenticated identity: %s", status)
		}
	}
	ar, br := makeRequest(a, as), makeRequest(b, bs)
	// A signs a syntactically valid request claiming B's device ID: the
	// registered key can authenticate the signature, but not the claim.
	claimed := a
	claimed.ID = b.ID
	cross := makeRequest(claimed, as)
	crossEnvelope, err := inspectACPEnvelope(ctx, cross.Body(), store, now)
	if err != nil || authenticateInspectedACPEnvelope(crossEnvelope) != nil {
		t.Fatal("cross-identity fixture did not authenticate A's signature", err)
	}
	if _, status := verifyAuthenticatedACPEnvelope(crossEnvelope, route.Key.SourceOperator, route.Key.Profile, now); status != ACPResultStatusBindingError {
		t.Fatalf("cross-identity claim was not rejected: %s", status)
	}
	verify(ar, a)
	verify(br, b)
	if ok, err := store.authorizeIntent(ctx, now, a); err != nil || ok {
		t.Fatal("identity alone authorized access", err)
	}
	state, err = store.grant(ctx, state.Revision, now, b.ID, 60)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.revoke(ctx, state.Revision, now, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	store, state, err = openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	// Revoked application grants may authenticate a request for a signed denial,
	// but neither key lookup nor signature is an admission.
	verify(ar, a)
	verify(br, b)
	if ok, err := store.authorizeIntent(ctx, now, a); err != nil || ok {
		t.Fatal("revoked device gained intent", err)
	}
	if ok, err := store.authorizeIntent(ctx, now, b); err != nil || !ok {
		t.Fatal("sibling lost intent", err)
	}
	tampered := br.Body()
	tampered[len(tampered)-1] ^= 1
	envelope, err := inspectACPEnvelope(ctx, tampered, store, now)
	if err == nil && authenticateInspectedACPEnvelope(envelope) == nil {
		t.Fatal("altered proof accepted")
	}
	unknown := bytes32ForSeed(0xff)
	if _, err = store.ResolveDeviceACPRequestKey(ctx, unknown[:], now); err == nil {
		t.Fatal("unknown key resolved")
	}
	if _, err = store.ResolveDeviceACPRequestKey(ctx, b.SigningKey.ID[:], b.CredentialExpiresAt); err == nil {
		t.Fatal("expired credential resolved")
	}
	if _, err = store.ResolveDeviceACPRequestKey(ctx, b.SigningKey.ID[:], now); err == nil {
		t.Fatal("rollback resolved identity")
	}
	t.Log("actual signed ACP envelopes authenticate independently from durable roster; revocation remains denial, sibling remains allowed; unknown, tampered, expired and rollback rejected")
}

func TestDesktopPolicyStoreMultiPreparedSuccessor(t *testing.T) {
	ctx := t.Context()
	now := uint64(acpTestNow)
	route, a, ap := multiPolicyFixture(t, 0x51)
	_, b, bp := multiPolicyFixture(t, 0x52)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	store, state, err := provisionDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range []identity.DeviceIdentity{a, b} {
		state, err = store.enroll(ctx, state.Revision, now, d, [][32]byte{ap, bp}[i])
		if err != nil {
			t.Fatal(err)
		}
		state, err = store.grant(ctx, state.Revision, now, d.ID, desktopMaxEntitlementSeconds)
		if err != nil {
			t.Fatal(err)
		}
	}
	ad, bd := bytes32ForSeed(0x71), bytes32ForSeed(0x72)
	state, err = store.recordIssued(ctx, state.Revision, now, a.ID, ad, now+60)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.recordIssued(ctx, state.Revision, now, b.ID, bd, now+60)
	if err != nil {
		t.Fatal(err)
	}
	next := bytes32ForSeed(0x73)
	state, err = store.prepareSuccessor(ctx, state.Revision, now+10, a.ID, ad, next, 1, now+90)
	if err != nil {
		t.Fatal(err)
	}
	row := state.Rows[0]
	if row.GrantDigest != ad || row.Prepared == nil || row.Prepared.Digest != next || row.Prepared.Generation != 2 || row.IssuedUntil != now+60 || state.Rows[1].GrantDigest != bd {
		t.Fatal("prepare changed committed lease or sibling")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision, now+10, b.ID, bd, next, 1, now+100); err == nil {
		t.Fatal("cross-owner prepared digest reused")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision-1, now+10, a.ID, ad, bytes32ForSeed(0x77), 1, now+100); err == nil {
		t.Fatal("stale revision prepared")
	}
	if _, err = store.confirmSuccessor(ctx, state.Revision, now+10, a.ID, ad, bd, 1); err == nil {
		t.Fatal("wrong digest confirmed")
	}
	if _, err = store.confirmSuccessor(ctx, state.Revision, now+10, a.ID, ad, next, 2); err == nil {
		t.Fatal("wrong generation confirmed")
	}
	if _, err = store.confirmWithdrawal(ctx, state.Revision, now+10, a.ID, ad); err == nil {
		t.Fatal("old grant incorrectly withdrawn")
	}
	state, err = store.confirmSuccessor(ctx, state.Revision, now+10, a.ID, ad, next, 1)
	if err != nil {
		t.Fatal(err)
	}
	row = state.Rows[0]
	if row.GrantDigest != next || row.Prepared != nil || row.LeaseGeneration != 2 || row.IssuedUntil != now+90 || row.EntitlementUntil != now+desktopMaxEntitlementSeconds || state.Rows[1].GrantDigest != bd {
		t.Fatal("exact applied successor did not commit independently")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision, now+10, a.ID, ad, bytes32ForSeed(0x76), 1, now+120); err == nil {
		t.Fatal("stale predecessor revived")
	}
	third := bytes32ForSeed(0x75)
	state, err = store.prepareSuccessor(ctx, state.Revision, now+10, a.ID, next, third, 2, now+120)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.revoke(ctx, state.Revision, now+10, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.confirmSuccessor(ctx, state.Revision, now+10, a.ID, next, third, 2); err == nil {
		t.Fatal("revocation lost to successor")
	}
	if _, err = store.confirmWithdrawal(ctx, state.Revision, now+10, a.ID, next); err == nil {
		t.Fatal("single predecessor receipt resolved uncertain successor")
	}
	if _, err = store.confirmRenewalWithdrawal(ctx, state.Revision, now+10, a.ID, next, bd, 2); err == nil {
		t.Fatal("wrong lineage receipt")
	}
	state, err = store.confirmRenewalWithdrawal(ctx, state.Revision, now+10, a.ID, next, third, 2)
	if err != nil {
		t.Fatal(err)
	}
	if state.Rows[0].Phase != desktopPolicyRevoked || state.Rows[0].Prepared == nil || state.Rows[0].Prepared.Digest != third || state.Rows[1].GrantDigest != bd {
		t.Fatal("terminal lineage or sibling lost")
	}
	_, restored, err := openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now+11)
	if err != nil || restored.Rows[0].Phase != desktopPolicyRevoked || restored.Rows[0].Prepared == nil || restored.Rows[0].Prepared.Digest != third {
		t.Fatal("terminal lineage lost on restart", err)
	}
	t.Log("prepared successor remains separate; exact applied generation commits, selective revoke wins, only verified two-digest withdrawal confirms")
}

func TestDesktopPolicyStoreMultiPreparedRestart(t *testing.T) {
	ctx := t.Context()
	now := uint64(acpTestNow)
	route, a, ap := multiPolicyFixture(t, 0x61)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	store, state, err := provisionDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.grant(ctx, state.Revision, now, a.ID, desktopMaxEntitlementSeconds)
	if err != nil {
		t.Fatal(err)
	}
	first, successor := bytes32ForSeed(0x91), bytes32ForSeed(0x92)
	state, err = store.recordIssued(ctx, state.Revision, now, a.ID, first, now+60)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.prepareSuccessor(ctx, state.Revision, now+1, a.ID, first, successor, 1, now+100)
	if err != nil {
		t.Fatal(err)
	}
	reopened, restored, err := openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now+2)
	if err != nil {
		t.Fatal(err)
	}
	row := restored.Rows[0]
	if row.Phase != desktopPolicyRevoking || row.RevokeIntent || row.GrantDigest != first || row.Prepared == nil || row.Prepared.Digest != successor {
		t.Fatal("uncertain lineage discarded")
	}
	if _, err = reopened.confirmSuccessor(ctx, restored.Revision, now+2, a.ID, first, successor, 1); err == nil {
		t.Fatal("restart committed old successor")
	}
	if _, err = reopened.confirmRenewalWithdrawal(ctx, restored.Revision, now+2, a.ID, first, successor, 1); err == nil {
		t.Fatal("unexpired lineage released")
	}
	restored, err = reopened.observe(ctx, now+101)
	if err != nil || restored.Rows[0].Phase != desktopPolicyRevoking {
		t.Fatal("clock fabricated receipt", err)
	}
	if _, err = reopened.confirmWithdrawal(ctx, restored.Revision, now+101, a.ID, first); err == nil {
		t.Fatal("partial withdrawal accepted")
	}
	restored, err = reopened.confirmRenewalWithdrawal(ctx, restored.Revision, now+101, a.ID, first, successor, 1)
	if err != nil {
		t.Fatal(err)
	}
	row = restored.Rows[0]
	if row.Phase != desktopPolicyAllowed || row.GrantDigest != ([32]byte{}) || row.Prepared != nil || row.LeaseGeneration != 0 || row.EntitlementUntil != now+desktopMaxEntitlementSeconds {
		t.Fatal("restart intent not preserved exactly")
	}
	t.Log("restart preserves both possible live digests; expiry is not acknowledgement; intent restored only after later exact trusted lineage receipt")
}

func TestDesktopPolicyStoreMultiPreparedSignedRenewRace(t *testing.T) {
	ctx := t.Context()
	now := uint64(acpTestNow)
	route, a, ap := multiPolicyFixture(t, 0x65)
	_, b, bp := multiPolicyFixture(t, 0x66)
	a.CredentialExpiresAt = now + 75
	as, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x65, 4)
	bs, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x66, 4)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	store, state, err := provisionDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range []identity.DeviceIdentity{a, b} {
		state, err = store.enroll(ctx, state.Revision, now, d, [][32]byte{ap, bp}[i])
		if err != nil {
			t.Fatal(err)
		}
		state, err = store.grant(ctx, state.Revision, now, d.ID, []uint64{80, 70}[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	ad, bd, successor := bytes32ForSeed(0xa1), bytes32ForSeed(0xb1), bytes32ForSeed(0xa2)
	state, err = store.recordIssued(ctx, state.Revision, now, a.ID, ad, now+60)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.recordIssued(ctx, state.Revision, now, b.ID, bd, now+60)
	if err != nil {
		t.Fatal(err)
	}
	verifiedRenew := func(device identity.DeviceIdentity, signer identity.Signer, prior [32]byte) VerifiedACPRequest {
		t.Helper()
		req := validACPRequest(signer.KeyRef())
		req.Device, req.Key.DeviceID, req.Key.DeviceGeneration = device, device.ID, device.CredentialGeneration
		signed, e := SignACPRenewRequest(ctx, RenewRequest{AcquireRequest: req, PreviousGrant: RouteGrantDigest(prior)}, signer, now)
		if e != nil {
			t.Fatal(e)
		}
		env, e := inspectACPEnvelope(ctx, signed.Body(), store, now)
		if e != nil || authenticateInspectedACPEnvelope(env) != nil {
			t.Fatal("signed Renew proof failed", e)
		}
		verified, status := verifyAuthenticatedACPEnvelope(env, route.Key.SourceOperator, route.Key.Profile, now)
		if status != "" || verified.DeviceID() != device.ID {
			t.Fatal("signed Renew binding failed", status)
		}
		return verified
	}
	// B can sign its own identity and claim A's previous grant in the frozen
	// request; the exact durable owner/digest comparison must reject it.
	foreign := verifiedRenew(b, bs, ad)
	renew, ok := foreign.Renew()
	if !ok {
		t.Fatal("missing signed previous grant")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision, now, foreign.DeviceID(), [32]byte(renew.PreviousGrant), successor, 1, now+65); err == nil {
		t.Fatal("foreign predecessor accepted")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision, now, a.ID, ad, successor, 1, now+76); err == nil {
		t.Fatal("credential expiry ignored")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision, now, b.ID, bd, successor, 1, now+71); err == nil {
		t.Fatal("admin expiry ignored")
	}
	if _, err = store.prepareSuccessor(ctx, state.Revision, now, a.ID, ad, successor, 1, now+181); err == nil {
		t.Fatal("short grant cap ignored")
	}
	verified := verifiedRenew(a, as, ad)
	renew, ok = verified.Renew()
	if !ok {
		t.Fatal("missing Renew request")
	}
	state, err = store.prepareSuccessor(ctx, state.Revision, now, verified.DeviceID(), [32]byte(renew.PreviousGrant), successor, 1, now+74)
	if err != nil {
		t.Fatal(err)
	}
	peerStore, err := newDesktopMultiPolicyStore(stateDir, anchorDir, route, [32]byte(pub), key)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	rev := state.Revision
	go func() { <-start; _, e := store.confirmSuccessor(ctx, rev, now, a.ID, ad, successor, 1); results <- e }()
	go func() { <-start; _, e := peerStore.revoke(ctx, rev, now, a.ID); results <- e }()
	close(start)
	e1, e2 := <-results, <-results
	if (e1 == nil) == (e2 == nil) {
		t.Fatalf("CAS must commit exactly one concurrent transition: %v/%v", e1, e2)
	}
	state, err = store.observe(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	// If applied confirmation won the CAS, retry the explicit admin revoke
	// at the current revision; never report the stale revoke as successful.
	if state.Rows[0].Phase == desktopPolicyIssued {
		if state.Rows[0].GrantDigest != successor {
			t.Fatal("wrong committed successor")
		}
		state, err = store.revoke(ctx, state.Revision, now, a.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	if state.Rows[0].Phase != desktopPolicyRevoking || !state.Rows[0].RevokeIntent || state.Rows[1].GrantDigest != bd {
		t.Fatal("revocation or sibling lost")
	}
	if _, err = store.confirmSuccessor(ctx, state.Revision, now, a.ID, ad, successor, 1); err == nil {
		t.Fatal("successor resurrected after revoke")
	}
	t.Log("actual signed frozen Renew authenticates; cross-owner preceding digest, bounds, concurrent CAS and post-revocation confirmation denied")
}

func TestDesktopPolicyStoreMultiPreparedExpiryEquality(t *testing.T) {
	ctx := t.Context()
	now := uint64(acpTestNow)
	route, a, ap := multiPolicyFixture(t, 0x67)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	store, state, err := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "state"), filepath.Join(root, "anchor"), route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.enroll(ctx, state.Revision, now, a, ap)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.grant(ctx, state.Revision, now, a.ID, 180)
	if err != nil {
		t.Fatal(err)
	}
	prior, successor := bytes32ForSeed(0x93), bytes32ForSeed(0x94)
	state, err = store.recordIssued(ctx, state.Revision, now, a.ID, prior, now+60)
	if err != nil {
		t.Fatal(err)
	}
	state, err = store.prepareSuccessor(ctx, state.Revision, now+10, a.ID, prior, successor, 1, now+90)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.confirmSuccessor(ctx, state.Revision, now+60, a.ID, prior, successor, 1); err == nil {
		t.Fatal("late apply resurrected expired prior at equality")
	}
	state, err = store.observe(ctx, now+60)
	if err != nil || state.Rows[0].Phase != desktopPolicyRevoking || state.Rows[0].Prepared == nil || state.Rows[0].Prepared.Digest != successor {
		t.Fatal("late confirmation erased uncertainty", err)
	}
	if _, err = store.confirmRenewalWithdrawal(ctx, state.Revision, now+60, a.ID, prior, successor, 1); err == nil {
		t.Fatal("unexpired possible successor removed")
	}
}

func TestDesktopPolicyStoreMultiPreparedCapacity(t *testing.T) {
	ctx := t.Context()
	now := uint64(acpTestNow)
	route, _, _ := multiPolicyFixture(t, 0x11)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	root := idempotencyTestRoot(t)
	stateDir, anchorDir := filepath.Join(root, "state"), filepath.Join(root, "anchor")
	store, state, err := provisionDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < desktopMultiPolicyCapacity; i++ {
		_, device, public := multiPolicyFixture(t, byte(i+1))
		state, err = store.enroll(ctx, state.Revision, now, device, public)
		if err != nil {
			t.Fatal(err)
		}
		state, err = store.grant(ctx, state.Revision, now, device.ID, desktopMaxEntitlementSeconds)
		if err != nil {
			t.Fatal(err)
		}
		prior, done, prepared := bytes32ForSeed(byte(i+64)), bytes32ForSeed(byte(i+96)), bytes32ForSeed(byte(i+128))
		state, err = store.recordIssued(ctx, state.Revision, now, device.ID, prior, now+60)
		if err != nil {
			t.Fatal(err)
		}
		state, err = store.prepareSuccessor(ctx, state.Revision, now, device.ID, prior, done, 1, now+90)
		if err != nil {
			t.Fatal(err)
		}
		state, err = store.confirmSuccessor(ctx, state.Revision, now, device.ID, prior, done, 1)
		if err != nil {
			t.Fatal(err)
		}
		state, err = store.prepareSuccessor(ctx, state.Revision, now, device.ID, done, prepared, 2, now+120)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(state.Rows) != desktopMultiPolicyCapacity {
		t.Fatal("capacity lost")
	}
	if err = assertMultiPolicyFileBound(stateDir, anchorDir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(store.statePath)
	if err != nil || info.Size() > desktopMultiPolicyMaxBytes {
		t.Fatal("unbounded roster", err)
	}
	_, restored, err := openDesktopMultiPolicyStore(ctx, stateDir, anchorDir, route, [32]byte(pub), key, now+1)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range restored.Rows {
		if row.Phase != desktopPolicyRevoking || row.LeaseGeneration != 2 || row.PreviousDigest == nil || row.Prepared == nil || row.Prepared.Generation != 3 {
			t.Fatal("bounded lineage lost")
		}
	}
	t.Logf("all 32 rows retain current, one prior and one possible successor in a bounded %d-byte snapshot; exact restart pending", info.Size())
}

// The source CAS can commit even if the gateway cannot persist its ACK. This
// is a committed current+previous pair, not a still-prepared candidate.
func TestDesktopPolicyStoreMultiCommittedPairWithdrawal(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprint(terminal), func(t *testing.T) {
			ctx := t.Context()
			now := uint64(acpTestNow)
			route, a, ap := multiPolicyFixture(t, 0x61)
			_, b, bp := multiPolicyFixture(t, 0x62)
			pub, key, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			defer clear(key)
			root := idempotencyTestRoot(t)
			sd, ad := filepath.Join(root, "state"), filepath.Join(root, "anchor")
			store, state, e := provisionDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now)
			if e != nil {
				t.Fatal(e)
			}
			for i, dev := range []identity.DeviceIdentity{a, b} {
				state, e = store.enroll(ctx, state.Revision, now, dev, [][32]byte{ap, bp}[i])
				if e != nil {
					t.Fatal(e)
				}
				state, e = store.grant(ctx, state.Revision, now, dev.ID, desktopMaxEntitlementSeconds)
				if e != nil {
					t.Fatal(e)
				}
			}
			prior, next, sibling := bytes32ForSeed(0x91), bytes32ForSeed(0x92), bytes32ForSeed(0x93)
			state, e = store.recordIssued(ctx, state.Revision, now, a.ID, prior, now+60)
			if e != nil {
				t.Fatal(e)
			}
			state, e = store.recordIssued(ctx, state.Revision, now, b.ID, sibling, now+120)
			if e != nil {
				t.Fatal(e)
			}
			state, e = store.prepareSuccessor(ctx, state.Revision, now+1, a.ID, prior, next, 1, now+100)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = store.confirmCommittedRenewalWithdrawal(ctx, state.Revision, now+1, a.ID, prior, next, 1, now+1, now+100); e == nil {
				t.Fatal("prepared pair misclassified as committed")
			}
			state, e = store.confirmSuccessor(ctx, state.Revision, now+1, a.ID, prior, next, 1)
			if e != nil {
				t.Fatal(e)
			}
			if terminal {
				state, e = store.revoke(ctx, state.Revision, now+2, a.ID)
				if e != nil {
					t.Fatal(e)
				}
			}
			reopened, restored, e := openDesktopMultiPolicyStore(ctx, sd, ad, route, [32]byte(pub), key, now+2)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = reopened.confirmRenewalWithdrawal(ctx, restored.Revision, now+2, a.ID, prior, next, 1); e == nil {
				t.Fatal("committed pair treated as prepared")
			}
			for _, bad := range []struct {
				owner, prior, next         [32]byte
				generation, issue, expires uint64
			}{{b.ID, prior, next, 1, now + 1, now + 100}, {a.ID, sibling, next, 1, now + 1, now + 100}, {a.ID, prior, sibling, 1, now + 1, now + 100}, {a.ID, prior, next, 2, now + 1, now + 100}, {a.ID, prior, next, 1, now + 2, now + 100}, {a.ID, prior, next, 1, now + 1, now + 99}} {
				if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, now+2, bad.owner, bad.prior, bad.next, bad.generation, bad.issue, bad.expires); e == nil {
					t.Fatal("wrong committed pair accepted")
				}
			}
			if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision-1, now+2, a.ID, prior, next, 1, now+1, now+100); e == nil {
				t.Fatal("stale source CAS")
			}
			at := now + 2
			if !terminal {
				if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, now+60, a.ID, prior, next, 1, now+1, now+100); !errors.Is(e, ErrPolicyDenied) {
					t.Fatal("prior expiry released unexpired successor", e)
				}
				restored, e = reopened.observe(ctx, now+99)
				if e != nil {
					t.Fatal(e)
				}
				if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, now+99, a.ID, prior, next, 1, now+1, now+100); !errors.Is(e, ErrPolicyDenied) {
					t.Fatal("early successor released", e)
				}
				at = now + 100
			}
			restored, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, at, a.ID, prior, next, 1, now+1, now+100)
			if e != nil {
				t.Fatal(e)
			}
			row := restored.Rows[0]
			if terminal {
				if row.Phase != desktopPolicyRevoked || row.PreviousDigest == nil || *row.PreviousDigest != prior || row.GrantDigest != next || !row.RevokeIntent {
					t.Fatal("terminal lineage lost")
				}
			} else if row.Phase != desktopPolicyAllowed || row.GrantDigest != ([32]byte{}) || row.PreviousDigest != nil || row.LeaseGeneration != 0 {
				t.Fatal("permission state incorrect")
			}
			if restored.Rows[1].GrantDigest != sibling || restored.Rows[1].Phase != desktopPolicyRevoking {
				t.Fatal("sibling changed")
			}
			if _, e = reopened.confirmCommittedRenewalWithdrawal(ctx, restored.Revision, at, a.ID, prior, next, 1, now+1, now+100); e == nil {
				t.Fatal("duplicate pair resolved")
			}
		})
	}
}
