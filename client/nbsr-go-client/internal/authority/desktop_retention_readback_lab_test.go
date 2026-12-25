//go:build roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestRoadmapRetentionPublicFreshReadback(t *testing.T) {
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	route, device, pub := multiPolicyFixture(t, 0x33)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	ap, ak, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(acpTestNow)
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "source-floor"), route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	getHead := func() SignedGenerationFloor {
		h, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	config := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
	provider := func(seq, lower uint64) retentionClockProvider {
		return func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
			s := retentionClockSample{Challenge: ch, Sequence: seq, Lower: lower, Upper: lower + 1}
			s.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(s)))
			return s, nil
		}
	}
	firstFloor := getHead()
	dir := filepath.Join(root, "anchor")
	anchor, first, e := provisionRetentionAnchor(ctx, dir, config, ak, firstFloor, provider(1, now))
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	current := getHead()
	currentHead, e := anchor.advance(ctx, first.Pin, current, provider(2, now+1))
	if e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(filepath.Join(dir, retentionAnchorFile))
	if e != nil {
		t.Fatal(e)
	}
	// Only public config, exact independently expected pin and a fresh query
	// enter this verifier; the separately held anchor and clock keys are on the responder.
	serve := func(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
		return anchor.freshReadback(ctx, ch, provider(3, now+2))
	}
	verified, e := queryRetentionReadback(ctx, config, current, currentHead.Pin, serve)
	if e != nil || verified.SourceRevision != state.Revision || verified.ClockLower != now+2 {
		t.Fatal("fresh readback failed", e)
	}
	var cached retentionFreshReadback
	capture := func(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
		r, e := serve(ctx, ch)
		cached = r
		return r, e
	}
	if _, e = queryRetentionReadback(ctx, config, current, currentHead.Pin, capture); e != nil {
		t.Fatal(e)
	}
	replay := func(context.Context, retentionClockChallenge) (retentionFreshReadback, error) { return cached, nil }
	if _, e = queryRetentionReadback(ctx, config, current, currentHead.Pin, replay); e == nil {
		t.Fatal("accepted replayed challenge")
	}
	tamper := func(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
		r, e := serve(ctx, ch)
		r.Signature[0] ^= 1
		return r, e
	}
	if _, e = queryRetentionReadback(ctx, config, current, currentHead.Pin, tamper); e == nil {
		t.Fatal("accepted tampered anchor proof")
	}
	if _, e = queryRetentionReadback(ctx, config, firstFloor, first.Pin, serve); e == nil {
		t.Fatal("accepted old source/anchor head")
	}
	if _, e = queryRetentionReadback(ctx, config, current, currentHead.Pin, func(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
		return anchor.freshReadback(ctx, ch, provider(2, now+1))
	}); e == nil {
		t.Fatal("accepted stale clock sequence")
	}
	if _, e = queryRetentionReadback(ctx, config, current, currentHead.Pin, nil); e == nil {
		t.Fatal("accepted missing responder")
	}
	after, e := os.ReadFile(filepath.Join(dir, retentionAnchorFile))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("readback altered state", e)
	}
}
