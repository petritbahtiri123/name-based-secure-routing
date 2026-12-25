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

func TestRetentionIndependentSourceKeysAndPipe(t *testing.T) {
	path := os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST")
	if path == "" || os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("actual pinned protected independent worker only")
	}
	hash, e := hex.DecodeString(os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_SHA256"))
	if e != nil || len(hash) != 32 {
		t.Fatal("missing role pin")
	}
	w := commissionedPinnedWorker{Path: path, SHA256: [32]byte(hash)}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	root := idempotencyTestRoot(t)
	sourceRoot, roleRoot := filepath.Join(root, "source"), filepath.Join(root, "retention")
	for _, p := range []string{sourceRoot, roleRoot} {
		if e = os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	rp, e := provisionIndependentPinnedRole(ctx, w, roleRoot)
	if e != nil || rp.Anchor == ([32]byte{}) || rp.Clock == ([32]byte{}) || rp.Anchor == rp.Clock {
		t.Fatal("independent provision", e)
	}
	if _, e = provisionIndependentPinnedRole(ctx, w, roleRoot); e == nil {
		t.Fatal("role re-provision accepted")
	}
	sourceKeys := filepath.Join(sourceRoot, "keys")
	if e = os.Mkdir(sourceKeys, 0700); e != nil {
		t.Fatal(e)
	}
	pins, e := provisionCommissionedIndependentSourceKeys(sourceKeys)
	if e != nil {
		t.Fatal(e)
	}
	if pins[2] != ([32]byte{}) || pins[3] != ([32]byte{}) {
		t.Fatal("source generated retention keys")
	}
	pins[2], pins[3] = rp.Anchor, rp.Clock
	keys, e := openCommissionedIndependentSourceKeys(sourceKeys, pins)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		for _, k := range keys {
			clear(k)
		}
	}()
	if len(keys[2]) != 0 || len(keys[3]) != 0 {
		t.Fatal("source opened retention keys")
	}
	for _, name := range []string{"retention-anchor.key", "retention-clock.key"} {
		if _, e = os.Lstat(filepath.Join(sourceKeys, name)); !os.IsNotExist(e) {
			t.Fatal("source has retention key storage")
		}
	}
	if _, e = openCommissionedSourceKeys(sourceKeys, pins); e == nil {
		t.Fatal("legacy key mode accepted independent source")
	}
	route, device, pub := multiPolicyFixture(t, 0x44)
	now := uint64(time.Now().Unix())
	device.CredentialNotBefore, device.CredentialExpiresAt = now-60, now+600
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(sourceRoot, "state"), filepath.Join(sourceRoot, "floor"), route, pins[0], keys[0], now)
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
	cfg, e := commissionedIndependentRetentionConfig(route, pins)
	if e != nil || cfg.Scope != source.scope {
		t.Fatal("derived route scope", e)
	}
	controller, e := startRetentionIndependentClient(ctx, w, roleRoot, cfg, retentionIndependentReply{})
	if e != nil {
		t.Fatal(e)
	}
	defer controller.abort()
	sourceIn, supervisorOut, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	supervisorIn, sourceOut, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer commissionedCloseFiles(sourceIn, sourceOut, supervisorIn, supervisorOut)
	done := make(chan error, 1)
	go func() { done <- serveCommissionedRetentionSource(ctx, controller, supervisorIn, supervisorOut) }()
	proxy, e := newCommissionedRetentionSourcePipe(cfg, sourceIn, sourceOut)
	if e != nil {
		t.Fatal(e)
	}
	f := floor()
	first, e := proxy.provision(ctx, f)
	if e != nil || first.Pin == ([32]byte{}) {
		t.Fatal("source provision", e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	f2 := floor()
	next, e := proxy.advance(ctx, first.Pin, f2)
	if e != nil || next.Body.SourceRevision != state.Revision {
		t.Fatal("source advance", e)
	}
	ch := retentionClockChallenge{Scope: cfg.Scope, PriorPin: next.Pin, SourceRevision: f2.Generation, SourceCheckpoint: f2.Checkpoint}
	if _, e = rand.Read(ch.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	rb, e := proxy.readback(ctx, ch)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = verifyRetentionFreshReadback(cfg, f2, next.Pin, ch, rb); e != nil {
		t.Fatal(e)
	}
	// Source cannot choose a historic anchor or supply a clock head, even when the source floor is signed.
	if _, e = proxy.advance(ctx, first.Pin, f); e == nil {
		t.Fatal("historic anchor accepted")
	}
	// Controller owns clock record; source sees only signed anchor and readback.
	latest := controller.snapshot()
	if latest.Clock == ([32]byte{}) || latest.Anchor != next.Pin || latest.ClockRecord.Body.Sample.Sequence < 3 {
		t.Fatal("controller current pair")
	}
	var _ ed25519.PrivateKey = keys[0]
	sourceOut.Close()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("supervisor cleanup")
	}
	if e = controller.close(ctx); e != nil {
		t.Fatal(e)
	}
}
