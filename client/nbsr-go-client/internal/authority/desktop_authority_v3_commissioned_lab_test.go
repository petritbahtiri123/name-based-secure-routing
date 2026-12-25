//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"path/filepath"
	"testing"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedSourceOpaqueSigner struct {
	crypto.Signer
	calls int
}

func (s *commissionedSourceOpaqueSigner) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls++
	return s.Signer.Sign(r, msg, opts)
}

func TestCommissionedSourceReadbackRaceAndRoster(t *testing.T) {
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	route, device, pub := multiPolicyFixture(t, 0x33)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	ap, ak, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	op, _, _ := ed25519.GenerateKey(rand.Reader)
	gp, _, _ := ed25519.GenerateKey(rand.Reader)
	ip, _, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(acpTestNow)
	signer := &commissionedSourceOpaqueSigner{Signer: sk}
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "source-floor"), route, [32]byte(sp), signer, now)
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	p := wirepeer.RoadmapAuthorityV3Profile{Version: wirepeer.RoadmapAuthorityV3CommissionedProfileName, Installation: [16]byte{1}, Scope: source.scope, GatewayScope: [32]byte{9}, Policy: [32]byte(route.Key.PolicyHash), SourceOperator: route.Key.SourceOperator, SourceProfile: route.Key.Profile, Service: route.Intent.ServiceIdentity, Operator: [32]byte(op), Gateway: [32]byte(gp), Issuer: [32]byte(ip), Source: [32]byte(sp), Anchor: [32]byte(ap), Clock: [32]byte(cp), OwnerCount: 1}
	p.WideOwners[0] = device.ID
	head := func() SignedGenerationFloor {
		f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	cfg := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
	var seq uint64
	clock := func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
		seq++
		s := retentionClockSample{Challenge: ch, Sequence: seq, Lower: now, Upper: now + 1}
		s.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(s)))
		return s, nil
	}
	anchor, retained, e := provisionRetentionAnchor(ctx, filepath.Join(root, "retention"), cfg, ak, head(), clock)
	if e != nil {
		t.Fatal(e)
	}
	serve := func(c context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
		return anchor.freshReadback(c, ch, clock)
	}
	localNow := func() uint64 { return now }
	before := signer.calls
	roster, f, e := source.signCommissionedRoster(ctx, p, route, retained.Pin, serve, localNow)
	if e != nil || roster.Signature == ([64]byte{}) || f.Generation != uint64(state.Revision) || signer.calls != before+1 {
		t.Fatal("source roster through opaque signer", e)
	}
	wrong := route
	wrong.Intent.ServiceIdentity = "other.service"
	wrongP := p
	wrongP.Service = wrong.Intent.ServiceIdentity
	if _, _, e = source.signCommissionedRoster(ctx, wrongP, wrong, retained.Pin, serve, localNow); e == nil {
		t.Fatal("changed commissioned route")
	}
	if _, _, e = source.signCommissionedRoster(ctx, p, route, retained.Pin, serve, func() uint64 { return now + 10 }); e == nil {
		t.Fatal("readback time window ignored")
	}
	if _, _, e = (*desktopMultiPolicyStore)(nil).signCommissionedFirstGrant(ctx, "", p, route, [32]byte{}, wirepeer.RoadmapAuthorityV3Row{}, f, VerifiedACPRequest{}, nil, nil, retained.Pin, serve, localNow); e == nil {
		t.Fatal("nil store accepted")
	}
	// Readback is completed before source-state locks are acquired. Mutate
	// the source after the anchor signs its old head; the helper detects
	// this exact stale snapshot instead of signing a superseded roster.
	before = signer.calls
	raced := func(c context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
		result, e := serve(c, ch)
		if e != nil {
			return result, e
		}
		state, e = source.grant(c, state.Revision, now, device.ID, 30)
		return result, e
	}
	if _, _, e = source.signCommissionedRoster(ctx, p, route, retained.Pin, raced, localNow); e == nil {
		t.Fatal("source mutation during readback accepted")
	}
	if signer.calls != before+1 {
		t.Fatal("stale proof signed; only mutation floor signature expected", signer.calls, before)
	}
	current := head()
	retained, e = anchor.advance(ctx, retained.Pin, current, clock)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = source.signCommissionedRoster(ctx, p, route, retained.Pin, serve, localNow); e == nil {
		t.Fatal("approved grant roster substituted for enrolled-only")
	}
	t.Log("opaque source signer; pinned anchor readback outside locks; concurrent source mutation fenced; approved grant cannot be re-commissioned")
}
