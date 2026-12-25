//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestRoadmapRetentionAnchorActualSourceHead(t *testing.T) {
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	route, device, pub := multiPolicyFixture(t, 0x31)
	sourcePub, sourceKey, _ := ed25519.GenerateKey(rand.Reader)
	anchorPub, anchorKey, _ := ed25519.GenerateKey(rand.Reader)
	clockPub, clockKey, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(acpTestNow)
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "source-floor"), route, [32]byte(sourcePub), sourceKey, now)
	if e != nil {
		t.Fatal(e)
	}
	head := func() SignedGenerationFloor {
		f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	config := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sourcePub), AnchorPin: [32]byte(anchorPub), ClockPin: [32]byte(clockPub)}
	bound := func(seq, lower, upper uint64) retentionClockProvider {
		return func(_ context.Context, c retentionClockChallenge) (retentionClockSample, error) {
			sample := retentionClockSample{Challenge: c, Sequence: seq, Lower: lower, Upper: upper}
			sample.Signature = [64]byte(ed25519.Sign(clockKey, retentionClockSigningBytes(sample)))
			return sample, nil
		}
	}
	dir := filepath.Join(root, "independent-anchor")
	anchor, first, e := provisionRetentionAnchor(ctx, dir, config, anchorKey, head(), bound(1, now, now+1))
	if e != nil {
		t.Fatal(e)
	}
	if first.Body.SourceRevision != state.Revision || first.Body.Clock.Lower != now {
		t.Fatal("wrong first head")
	}
	oldBytes, e := os.ReadFile(filepath.Join(dir, retentionAnchorFile))
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	nextHead := head()
	second, e := anchor.advance(ctx, first.Pin, nextHead, bound(2, now+1, now+2))
	if e != nil || second.Body.SourceRevision != state.Revision || second.Pin == first.Pin {
		t.Fatal("advance failed", e)
	}
	if _, e = anchor.advance(ctx, second.Pin, nextHead, bound(1, now+1, now+2)); e == nil {
		t.Fatal("accepted clock replay")
	}
	if _, e = anchor.advance(ctx, second.Pin, nextHead, bound(3, now-1, now)); e == nil {
		t.Fatal("accepted clock rollback")
	}
	forged := nextHead
	forged.Checkpoint[0] ^= 1
	if _, e = anchor.advance(ctx, second.Pin, forged, bound(3, now+2, now+3)); e == nil {
		t.Fatal("accepted forged source head")
	}
	if _, _, e = openRetentionAnchor(ctx, dir, config, anchorKey, first.Pin); e == nil {
		t.Fatal("accepted stale expected pin")
	}
	reopened, recovered, e := openRetentionAnchor(ctx, dir, config, anchorKey, second.Pin)
	if e != nil || recovered.Pin != second.Pin {
		t.Fatal("restart failed", e)
	}
	if _, e = reopened.advance(ctx, second.Pin, nextHead, bound(3, now+2, now+6)); e == nil {
		t.Fatal("accepted excessively uncertain clock")
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := reopened.advance(ctx, second.Pin, nextHead, bound(3, now+2, now+3))
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("CAS successes = %d", successes)
	}
	// A copied signed old record is rejected under the independently held newer pin.
	if e = os.WriteFile(filepath.Join(dir, retentionAnchorFile), oldBytes, 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = openRetentionAnchor(ctx, dir, config, anchorKey, second.Pin); e == nil {
		t.Fatal("signed rollback accepted")
	}
	if _, _, e = provisionRetentionAnchor(ctx, dir, config, anchorKey, nextHead, bound(4, now+3, now+4)); e == nil {
		t.Fatal("reprovisioned initialized directory")
	}
}

func TestRoadmapRetentionAnchorRejectsWrongClockAndSource(t *testing.T) {
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	route, device, pub := multiPolicyFixture(t, 0x32)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	ap, ak, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(acpTestNow)
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "source-floor"), route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	head := func() SignedGenerationFloor {
		f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	c := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
	var replay retentionClockSample
	clock := func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
		sample := retentionClockSample{Challenge: ch, Sequence: 1, Lower: now, Upper: now + 1}
		sample.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(sample)))
		replay = sample
		return sample, nil
	}
	initial := head()
	dir := filepath.Join(root, "anchor")
	a, h, e := provisionRetentionAnchor(ctx, dir, c, ak, initial, clock)
	if e != nil {
		t.Fatal(e)
	}
	bad := c
	bad.ClockPin = bad.SourcePin
	if _, _, e = openRetentionAnchor(ctx, dir, bad, ak, h.Pin); e == nil {
		t.Fatal("role key alias accepted")
	}
	if _, _, e = openRetentionAnchor(ctx, dir, c, sk, h.Pin); e == nil {
		t.Fatal("wrong anchor key accepted")
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	current := head()
	before, e := os.ReadFile(filepath.Join(dir, retentionAnchorFile))
	if e != nil {
		t.Fatal(e)
	}
	replay.Sequence = 2 // Even a validly re-signed sample for the earlier challenge is not fresh.
	replay.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(replay)))
	for name, p := range map[string]retentionClockProvider{
		"missing":            nil,
		"replayed-challenge": func(context.Context, retentionClockChallenge) (retentionClockSample, error) { return replay, nil },
		"wrong-key": func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
			v := retentionClockSample{Challenge: ch, Sequence: 2, Lower: now, Upper: now + 1}
			v.Signature = [64]byte(ed25519.Sign(sk, retentionClockSigningBytes(v)))
			return v, nil
		},
		"wrong-scope": func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
			ch.Scope[0] ^= 1
			v := retentionClockSample{Challenge: ch, Sequence: 2, Lower: now, Upper: now + 1}
			v.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(v)))
			return v, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, e := a.advance(ctx, h.Pin, current, p); e == nil {
				t.Fatal("unexpected acceptance")
			}
		})
	}
	after, e := os.ReadFile(filepath.Join(dir, retentionAnchorFile))
	if e != nil || string(before) != string(after) || len(after) > retentionAnchorMaxBytes {
		t.Fatal("failed input changed bounded state", e)
	}
	if e = os.Remove(filepath.Join(dir, retentionAnchorFile)); e != nil {
		t.Fatal(e)
	}
	if _, _, e = openRetentionAnchor(ctx, dir, c, ak, h.Pin); e == nil {
		t.Fatal("missing state recovered")
	}
}
