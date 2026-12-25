//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRetentionDurableClockRestart(t *testing.T) {
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	route, device, pub := multiPolicyFixture(t, 0x41)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	ap, _, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	defer clear(sk)
	defer clear(ck)
	now := uint64(acpTestNow)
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
	c := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
	challenge := func(f SignedGenerationFloor) retentionClockChallenge {
		var nonce [32]byte
		if _, e := rand.Read(nonce[:]); e != nil {
			t.Fatal(e)
		}
		return retentionClockChallenge{Scope: c.Scope, Nonce: nonce, SourceRevision: f.Generation, SourceCheckpoint: f.Checkpoint}
	}
	dir := filepath.Join(root, "clock")
	sampleTime := func(lower, upper uint64) retentionClockInterval {
		return func(context.Context) (uint64, uint64, error) { return lower, upper, nil }
	}
	f := floor()
	ch := challenge(f)
	clock, a, e := provisionRetentionDurableClock(ctx, dir, c, ck, f, ch, sampleTime(now, now+1))
	if e != nil || a.Sample.Sequence != 1 || !retentionClockVerified(c, a.Sample, ch) {
		t.Fatal("first sample", e)
	}
	old, e := os.ReadFile(filepath.Join(dir, retentionDurableClockFile))
	if e != nil {
		t.Fatal(e)
	}
	if sha256.Sum256(old) != a.Pin {
		t.Fatal("pin")
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	f2 := floor()
	ch2 := challenge(f2)
	b, e := clock.advance(ctx, a.Pin, f2, ch2, sampleTime(now+1, now+2))
	if e != nil || b.Sample.Sequence != 2 || b.Pin == a.Pin {
		t.Fatal("advance", e)
	}
	reopened, e := openRetentionDurableClock(ctx, dir, c, ck, b.Pin)
	if e != nil {
		t.Fatal("open", e)
	}
	if _, e = openRetentionDurableClock(ctx, dir, c, ck, a.Pin); e == nil {
		t.Fatal("old external clock pin")
	}
	if _, e = reopened.advance(ctx, b.Pin, f2, ch2, sampleTime(now+1, now+2)); e == nil {
		t.Fatal("duplicate challenge")
	}
	if _, e = reopened.advance(ctx, b.Pin, f, ch, sampleTime(now+2, now+3)); e == nil {
		t.Fatal("stale source")
	}
	forged := f2
	forged.Checkpoint[0] ^= 1
	if _, e = reopened.advance(ctx, b.Pin, forged, challenge(forged), sampleTime(now+2, now+3)); e == nil {
		t.Fatal("forged source")
	}
	if _, e = reopened.advance(ctx, b.Pin, f2, challenge(f2), sampleTime(now, now+1)); e == nil {
		t.Fatal("clock rollback")
	}
	if _, e = reopened.advance(ctx, b.Pin, f2, challenge(f2), sampleTime(now+2, now+8)); e == nil {
		t.Fatal("uncertain clock")
	}
	var wg sync.WaitGroup
	results := make(chan retentionDurableClockHead, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, e := reopened.advance(ctx, b.Pin, f2, challenge(f2), sampleTime(now+2, now+3))
			if e == nil {
				results <- h
			}
		}()
	}
	wg.Wait()
	close(results)
	var last retentionDurableClockHead
	count := 0
	for h := range results {
		count++
		last = h
	}
	if count != 1 || last.Sample.Sequence != 3 {
		t.Fatalf("CAS successes %d sequence %d", count, last.Sample.Sequence)
	}
	if e = os.WriteFile(filepath.Join(dir, retentionDurableClockFile), old, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = openRetentionDurableClock(ctx, dir, c, ck, last.Pin); e == nil {
		t.Fatal("signed old clock restored")
	}
	if _, _, e = provisionRetentionDurableClock(ctx, dir, c, ck, f2, challenge(f2), sampleTime(now+3, now+4)); e == nil {
		t.Fatal("reprovision accepted")
	}
}
