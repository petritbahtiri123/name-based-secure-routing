//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRetentionIndependentBinaryProcess(t *testing.T) {
	path := os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST")
	if path == "" || os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires exact protected role binary")
	}
	hash, e := hex.DecodeString(os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_SHA256"))
	if e != nil || len(hash) != 32 {
		t.Fatal("missing exact role pin")
	}
	w := commissionedPinnedWorker{Path: path, SHA256: [32]byte(hash)}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	root := idempotencyTestRoot(t)
	independent := filepath.Join(root, "independent")
	keys := filepath.Join(independent, "keys")
	if e = os.Mkdir(independent, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(keys, 0700); e != nil {
		t.Fatal(e)
	}
	ap, e := NewDesktopLabProtectedKey(filepath.Join(keys, "retention-anchor.key"))
	if e != nil {
		t.Fatal(e)
	}
	cp, e := NewDesktopLabProtectedKey(filepath.Join(keys, "retention-clock.key"))
	if e != nil || cp == ap {
		t.Fatal("clock role key", e)
	}
	route, device, pub := multiPolicyFixture(t, 0x43)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	defer clear(sk)
	now := uint64(time.Now().Unix())
	device.CredentialNotBefore, device.CredentialExpiresAt = now-60, now+600
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "floor"), route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	floor := func() SignedGenerationFloor {
		f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	c := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: ap, ClockPin: cp}
	wrong := w
	wrong.SHA256[0] ^= 1
	if bad, e := startRetentionIndependentClient(ctx, wrong, independent, c, retentionIndependentReply{}); e == nil {
		bad.abort()
		t.Fatal("wrong executable pin")
	}
	cli, e := startRetentionIndependentClient(ctx, w, independent, c, retentionIndependentReply{})
	if e != nil {
		t.Fatal(e)
	}
	defer cli.abort()
	f := floor()
	first, e := cli.call(ctx, "provision", f, [32]byte{}, retentionClockChallenge{})
	if e != nil || first.Record.Body.Clock.Sequence != 1 {
		t.Fatal("initial state", e)
	}
	oldA, e := os.ReadFile(filepath.Join(independent, "anchor", retentionAnchorFile))
	if e != nil {
		t.Fatal(e)
	}
	oldC, e := os.ReadFile(filepath.Join(independent, "clock", retentionDurableClockFile))
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	f2 := floor()
	second, e := cli.call(ctx, "advance", f2, first.Anchor, retentionClockChallenge{})
	if e != nil || second.Record.Body.Clock.Sequence != 2 {
		t.Fatal("warm advance", e)
	}
	if _, e = cli.call(ctx, "advance", f, first.Anchor, retentionClockChallenge{}); e == nil {
		t.Fatal("source can choose old head")
	}
	if e = cli.close(ctx); e != nil {
		t.Fatal(e)
	}
	// Controller retains signed previous pair, separately from source and worker roots.
	resumed, e := startRetentionIndependentClient(ctx, w, independent, c, second)
	if e != nil {
		t.Fatal(e)
	}
	defer resumed.abort()
	challenge := retentionClockChallenge{Scope: c.Scope, PriorPin: second.Anchor, SourceRevision: f2.Generation, SourceCheckpoint: f2.Checkpoint}
	if _, e = rand.Read(challenge.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	third, e := resumed.call(ctx, "readback", f2, second.Anchor, challenge)
	if e != nil || third.ClockRecord.Body.Sample.Sequence != 3 {
		t.Fatal("cold worker refresh", e)
	}
	if _, e = verifyRetentionFreshReadback(c, f2, second.Anchor, challenge, third.Readback); e != nil {
		t.Fatal(e)
	}
	// The actual source authority now uses only the remote protected controller.
	// It never receives either private anchor/clock key or the clock head pin.
	issuerPub, issuer, _ := ed25519.GenerateKey(rand.Reader)
	defer clear(issuer)
	policy, e := newCommissionedSourceAuthorityWithTrust(ctx, source, route, issuer, [32]byte(issuerPub), []byte("commissioned-test"), newIndependentCommissionedRetentionTrust(resumed), third.Anchor, func() uint64 { return now })
	if e != nil {
		t.Fatal("source remote trust", e)
	}
	signer, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x43, 4)
	request := func(id byte) VerifiedACPRequest {
		ar := validACPRequest(signer.KeyRef())
		ar.Device = device
		ar.Key.DeviceID, ar.Key.DeviceGeneration = device.ID, device.CredentialGeneration
		ar.RequestID = [16]byte{id}
		ar.DeadlineUnix, ar.Intent.ExpiresAt = now+20, now+30
		ar.Workload.CredentialExpiresAt, ar.Workload.PolicyExpiresAt = now+600, now+600
		signed, e := SignACPAcquireRequest(ctx, ar, signer, now)
		if e != nil {
			t.Fatal(e)
		}
		envelope, e := inspectACPEnvelope(ctx, signed.Body(), policy, now)
		if e != nil {
			t.Fatal(e)
		}
		if e = authenticateInspectedACPEnvelope(envelope); e != nil {
			t.Fatal(e)
		}
		verified, status := verifyAuthenticatedACPEnvelope(envelope, route.Key.SourceOperator, route.Key.Profile, now)
		if status != "" {
			t.Fatal("verified ACP", status)
		}
		return verified
	}
	deny := func(v VerifiedACPRequest) {
		decision, e := policy.DecideAuthority(ctx, v)
		if e != nil || decision.Status != ACPResultStatusPolicyDenied || len(decision.Artifact) != 0 {
			t.Fatal("not explicit source denial", decision.Status, e)
		}
	}
	deny(request(1))
	state, e = source.grant(ctx, state.Revision, now, device.ID, 100)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = policy.syncHead(ctx, state.Revision); e != nil {
		t.Fatal("source grant sync", e)
	}
	decision, e := policy.DecideAuthority(ctx, request(2))
	if e != nil || decision.Status != ACPResultStatusSuccess || len(decision.Artifact) == 0 {
		t.Fatal("actual source grant", decision.Status, e)
	}
	state, e = source.observe(ctx, now)
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.revoke(ctx, state.Revision, now, device.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = policy.syncHead(ctx, state.Revision); e != nil {
		t.Fatal("source revoke sync", e)
	}
	deny(request(3))
	// Fresh source and external clock proof must correspond to the latest signed floor.
	latest := resumed.snapshot()
	newest := floor()
	if latest.Record.Body.SourceRevision != newest.Generation || latest.Record.Body.SourceCheckpoint != newest.Checkpoint {
		t.Fatal("source proof not current")
	}
	challenge = retentionClockChallenge{Scope: c.Scope, PriorPin: latest.Anchor, SourceRevision: newest.Generation, SourceCheckpoint: newest.Checkpoint}
	if _, e = rand.Read(challenge.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	pending := request(4)
	if e = resumed.close(ctx); e != nil {

		t.Fatal(e)
	}
	if d, e := policy.DecideAuthority(ctx, pending); e == nil || len(d.Artifact) != 0 {
		t.Fatal("unavailable role released source decision", e)
	}
	if e = os.WriteFile(filepath.Join(independent, "anchor", retentionAnchorFile), oldA, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(independent, "clock", retentionDurableClockFile), oldC, 0600); e != nil {
		t.Fatal(e)
	}
	rolled, e := startRetentionIndependentClient(ctx, w, independent, c, latest)
	if e != nil {
		t.Fatal(e)
	}
	defer rolled.abort()
	if _, e = rand.Read(challenge.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	if _, e = rolled.call(ctx, "readback", newest, latest.Anchor, challenge); e == nil {
		t.Fatal("rolled state accepted with latest independent pins")
	}
	t.Log("pinned standalone worker warm operation and cold reopen; external pair pin denies source rollback")
}
