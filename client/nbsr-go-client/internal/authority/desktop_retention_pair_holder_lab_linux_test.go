//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRetentionPairHolderProcess(t *testing.T) {
	path := os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST")
	if path == "" || os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("exact protected worker required")
	}
	d, e := hex.DecodeString(os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_SHA256"))
	if e != nil || len(d) != 32 {
		t.Fatal("binary pin")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	w := commissionedPinnedWorker{Path: path, SHA256: [32]byte(d)}
	root := idempotencyTestRoot(t)
	independent, holderRoot, sourceRoot, floorRoot := filepath.Join(root, "independent"), filepath.Join(root, "holder"), filepath.Join(root, "source"), filepath.Join(root, "floor")
	for _, p := range []string{independent, holderRoot} {
		if e = os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	rp, e := provisionIndependentPinnedRole(ctx, w, independent)
	if e != nil {
		t.Fatal(e)
	}
	route, device, pub := multiPolicyFixture(t, 0x43)
	sp, sk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(sk)
	now := uint64(time.Now().Unix())
	device.CredentialNotBefore, device.CredentialExpiresAt = now-60, now+600
	src, state, e := provisionDesktopMultiPolicyStore(ctx, sourceRoot, floorRoot, route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	floor := func() SignedGenerationFloor {
		v, e := src.floor.Load(ctx, src.floor.sourceOperator, src.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	cfg := retentionAnchorConfig{Scope: src.scope, SourceOperator: src.floor.sourceOperator, Profile: src.floor.profile, SourcePin: [32]byte(sp), AnchorPin: rp.Anchor, ClockPin: rp.Clock}
	if _, e = newRetentionPairHolder(independent, cfg, independent, sourceRoot, floorRoot); e == nil {
		t.Fatal("holder overlaps role root")
	}
	holder, e := newRetentionPairHolder(holderRoot, cfg, independent, sourceRoot, floorRoot)
	if e != nil {
		t.Fatal(e)
	}
	cli, e := startRetentionIndependentClientHeld(ctx, w, independent, cfg, holder, [32]byte{})
	if e != nil {
		t.Fatal(e)
	}
	defer cli.abort()
	first, e := cli.call(ctx, "provision", floor(), [32]byte{}, retentionClockChallenge{})
	if e != nil {
		t.Fatal(e)
	}
	pin1 := cli.holderPin
	raw1, e := os.ReadFile(holder.path)
	if e != nil {
		t.Fatal(e)
	}
	if stored, e := holder.load(ctx, pin1); e != nil || stored != first {
		t.Fatal("persist before return", e)
	}
	state, e = src.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	second, e := cli.call(ctx, "advance", floor(), first.Anchor, retentionClockChallenge{})
	if e != nil {
		t.Fatal(e)
	}
	pin2 := cli.holderPin
	if pin1 == pin2 {
		t.Fatal("holder pin unchanged")
	}
	if _, e = holder.load(ctx, pin1); e == nil {
		t.Fatal("old pin accepted")
	}
	if _, e = holder.commit(ctx, pin1, second); e == nil {
		t.Fatal("stale holder CAS accepted")
	}
	if _, e = holder.commit(ctx, pin2, first); e == nil {
		t.Fatal("rolled reply accepted")
	}
	if e = cli.close(ctx); e != nil {
		t.Fatal(e)
	}
	if bad, e := startRetentionIndependentClientHeld(ctx, w, independent, cfg, holder, [32]byte{}); e == nil {
		bad.abort()
		t.Fatal("existing holder provisioned without pin")
	}
	// Trusted test holds exact SHA from the previous acknowledgement, not from disk.
	restarted, e := startRetentionIndependentClientHeld(ctx, w, independent, cfg, holder, pin2)
	if e != nil {
		t.Fatal(e)
	}
	defer restarted.abort()
	f := floor()
	ch := retentionClockChallenge{Scope: cfg.Scope, PriorPin: second.Anchor, SourceRevision: f.Generation, SourceCheckpoint: f.Checkpoint}
	if _, e = rand.Read(ch.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	third, e := restarted.call(ctx, "readback", f, second.Anchor, ch)
	if e != nil || third.ClockRecord.Body.Sample.Sequence != 3 || restarted.holderPin == pin2 {
		t.Fatal("cold reopen monotone", e)
	}
	pin3 := restarted.holderPin
	// Simulate holder rollback between worker response and holder CAS.
	if e = os.WriteFile(holder.path, raw1, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = rand.Read(ch.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	if bad, e := restarted.call(ctx, "readback", f, third.Anchor, ch); e == nil || bad != (retentionIndependentReply{}) {
		t.Fatal("uncommitted reply released")
	}
	if restarted.ctx.Err() == nil {
		t.Fatal("failed holder CAS did not fence controller")
	}
	restarted.abort()
	// External trusted pin remains newest; restored holder cannot be loaded.
	if bad, e := startRetentionIndependentClientHeld(ctx, w, independent, cfg, holder, pin3); e == nil {
		bad.abort()
		t.Fatal("restored holder accepted")
	}
	// Even explicitly supplying the old holder pin cannot revive a newer worker.
	wrong, e := startRetentionIndependentClientHeld(ctx, w, independent, cfg, holder, pin1)
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.abort()
	oldFloor := SignedGenerationFloor{SourceOperator: cfg.SourceOperator, Profile: cfg.Profile, Generation: first.Record.Body.SourceRevision, Checkpoint: first.Record.Body.SourceCheckpoint, SignedEvidence: first.Record.Body.SourceSignature[:]}
	ch = retentionClockChallenge{Scope: cfg.Scope, PriorPin: first.Anchor, SourceRevision: oldFloor.Generation, SourceCheckpoint: oldFloor.Checkpoint}
	if _, e = rand.Read(ch.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	if _, e = wrong.call(ctx, "readback", oldFloor, first.Anchor, ch); e == nil {
		t.Fatal("old holder+new worker accepted")
	}
	t.Log("durable holder separate root, exact retained pins, commit before response, monotone cold worker, stale/rollback denied")
}
