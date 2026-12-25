//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"path/filepath"
	"testing"
)

type commissionedBadIssuer struct{ crypto.Signer }

func (s commissionedBadIssuer) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig, e := s.Signer.Sign(r, msg, opts)
	if e == nil {
		sig[0] ^= 1
	}
	return sig, e
}

func TestCommissionedProtectedIssuerBytes(t *testing.T) {
	route, _, _ := multiPolicyFixture(t, 0x31)
	ip, key, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(acpTestNow)
	route.Intent.ExpiresAt = now + 30
	in := DemoRouteGrantInput{Key: route.Key, Intent: route.Intent, NotBefore: now, Nonce: [16]byte{1}, KID: []byte("commissioned-test")}
	old, e := SignDemoRouteGrant(t.Context(), in, key)
	if e != nil {
		t.Fatal(e)
	}
	opaque := &commissionedSourceOpaqueSigner{Signer: key}
	got, e := signCommissionedRouteGrant(t.Context(), in, opaque, [32]byte(ip))
	if e != nil || opaque.calls != 1 || !bytes.Equal(got, old) {
		t.Fatal("protected issuer changed wire bytes", e)
	}
	wrong := [32]byte(ip)
	wrong[0] ^= 1
	if _, e = signCommissionedRouteGrant(t.Context(), in, opaque, wrong); e == nil {
		t.Fatal("wrong pinned issuer")
	}
	if _, e = signCommissionedRouteGrant(t.Context(), in, commissionedBadIssuer{key}, [32]byte(ip)); e == nil {
		t.Fatal("invalid returned signature")
	}
	for _, bad := range []crypto.Signer{nil, (*commissionedSourceOpaqueSigner)(nil), ed25519.PrivateKey{1}} {
		if _, e = signCommissionedRouteGrant(t.Context(), in, bad, [32]byte(ip)); e == nil {
			t.Fatal("invalid issuer accepted")
		}
	}
}

func TestCommissionedRuntimeAuthenticatedDecisions(t *testing.T) {
	for _, fault := range []string{"normal", "issuer-signature", "anchor-after-issue"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			root := idempotencyTestRoot(t)
			route, a, ap := multiPolicyFixture(t, 0x71)
			_, b, bp := multiPolicyFixture(t, 0x72)
			as, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x71, 4)
			bs, _, _ := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x72, 4)
			sp, sk, _ := ed25519.GenerateKey(rand.Reader)
			anp, ank, _ := ed25519.GenerateKey(rand.Reader)
			cp, ck, _ := ed25519.GenerateKey(rand.Reader)
			ip, ik, _ := ed25519.GenerateKey(rand.Reader)
			now := uint64(acpTestNow)
			clock := func() uint64 { return now }
			store, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "floor"), route, [32]byte(sp), sk, now)
			if e != nil {
				t.Fatal(e)
			}
			state, e = store.enroll(ctx, state.Revision, now, a, ap)
			if e != nil {
				t.Fatal(e)
			}
			state, e = store.enroll(ctx, state.Revision, now, b, bp)
			if e != nil {
				t.Fatal(e)
			}
			cfg := retentionAnchorConfig{Scope: store.scope, SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(anp), ClockPin: [32]byte(cp)}
			var seq uint64
			flunk := false
			clockProvider := func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
				if flunk {
					return retentionClockSample{}, errors.New("synthetic independent clock unavailable")
				}
				seq++
				s := retentionClockSample{Challenge: ch, Sequence: seq, Lower: now, Upper: now + 1}
				s.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(s)))
				return s, nil
			}
			floor, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
			if e != nil {
				t.Fatal(e)
			}
			anchor, retained, e := provisionRetentionAnchor(ctx, filepath.Join(root, "retention"), cfg, ank, floor, clockProvider)
			if e != nil {
				t.Fatal(e)
			}
			var signer crypto.Signer = &commissionedSourceOpaqueSigner{Signer: ik}
			if fault == "issuer-signature" {
				signer = commissionedBadIssuer{ik}
			}
			policy, e := newCommissionedSourceAuthority(ctx, store, route, signer, [32]byte(ip), []byte("commissioned-test"), anchor, retained.Pin, clockProvider, clock)
			if e != nil {
				t.Fatal(e)
			}
			makeReq := func(device identity.DeviceIdentity, s identity.Signer, id byte) AcquireRequest {
				r := validACPRequest(s.KeyRef())
				r.Device = device
				r.Key.DeviceID = device.ID
				r.Key.DeviceGeneration = device.CredentialGeneration
				r.RequestID = [16]byte{id}
				r.DeadlineUnix = now + 20
				r.Intent.ExpiresAt = now + 30
				return r
			}
			authenticated := func(signed SignedACPRequest) VerifiedACPRequest {
				t.Helper()
				envelope, e := inspectACPEnvelope(ctx, signed.Body(), policy, now)
				if e != nil {
					t.Fatal(e)
				}
				if e = authenticateInspectedACPEnvelope(envelope); e != nil {
					t.Fatal(e)
				}
				req, status := verifyAuthenticatedACPEnvelope(envelope, route.Key.SourceOperator, route.Key.Profile, now)
				if status != "" {
					t.Fatal(status)
				}
				return req
			}
			acquire := func(input AcquireRequest, s identity.Signer) VerifiedACPRequest {
				t.Helper()
				signed, e := SignACPAcquireRequest(ctx, input, s, now)
				if e != nil {
					t.Fatal(e)
				}
				return authenticated(signed)
			}
			renew := func(input AcquireRequest, prior [32]byte, s identity.Signer) VerifiedACPRequest {
				t.Helper()
				signed, e := SignACPRenewRequest(ctx, RenewRequest{AcquireRequest: input, PreviousGrant: RouteGrantDigest(prior)}, s, now)
				if e != nil {
					t.Fatal(e)
				}
				return authenticated(signed)
			}
			deny := func(req VerifiedACPRequest) {
				t.Helper()
				v, e := policy.DecideAuthority(ctx, req)
				if e != nil || v.Status != ACPResultStatusPolicyDenied || len(v.Artifact) != 0 {
					t.Fatal("not explicit denial", v.Status, e)
				}
			}
			// Deliberately advance time between commissioning and key resolution.
			// The authentication lookup must advance the anchor before Decide.
			now++
			ar := makeReq(a, as, 1)
			br := makeReq(b, bs, 2)
			deny(acquire(ar, as))
			deny(acquire(br, bs))
			state, e = store.observe(ctx, now)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = policy.syncHead(ctx, state.Revision); e != nil {
				t.Fatal(e)
			}
			state, e = store.grant(ctx, state.Revision, now, a.ID, 100)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = policy.syncHead(ctx, state.Revision); e != nil {
				t.Fatal(e)
			}
			if fault == "anchor-after-issue" {
				flunk = true
			}
			ar.RequestID[0] = 3
			var result ACPDecision
			if fault == "normal" {
				wrong := ar
				wrong.RequestID[0] = 10
				wrong.Key.PolicyGeneration++
				deny(acquire(wrong, as))
				// Two independently signed acquires race for one explicit grant.
				other := ar
				other.RequestID[0] = 11
				first, second := acquire(ar, as), acquire(other, as)
				type verdict struct {
					decision ACPDecision
					err      error
				}
				out := make(chan verdict, 2)
				start := make(chan struct{})
				for _, verified := range []VerifiedACPRequest{first, second} {
					go func(v VerifiedACPRequest) { <-start; d, err := policy.DecideAuthority(ctx, v); out <- verdict{d, err} }(verified)
				}
				close(start)
				var successes, denies int
				for i := 0; i < 2; i++ {
					v := <-out
					if v.err != nil {
						t.Fatal(v.err)
					}
					switch v.decision.Status {
					case ACPResultStatusSuccess:
						successes++
						result = v.decision
					case ACPResultStatusPolicyDenied:
						denies++
						if len(v.decision.Artifact) != 0 {
							t.Fatal("denial released artifact")
						}
					default:
						t.Fatal("unexpected result", v.decision.Status)
					}
				}
				if successes != 1 || denies != 1 {
					t.Fatal("concurrent acquire did not enforce single issuance", successes, denies)
				}
			} else {
				result, e = policy.DecideAuthority(ctx, acquire(ar, as))
			}
			if fault != "normal" {
				if e == nil || len(result.Artifact) != 0 || result.Status == ACPResultStatusSuccess {
					t.Fatal("failed issuer/anchor released grant", result.Status, e)
				}
				current, e := store.observe(ctx, now)
				if e != nil {
					t.Fatal(e)
				}
				for _, row := range current.Rows {
					if row.Device.ID == a.ID {
						if fault == "issuer-signature" && row.Phase != desktopPolicyAllowed {
							t.Fatal("invalid issuer mutated store")
						}
						if fault == "anchor-after-issue" && row.Phase != desktopPolicyIssued {
							t.Fatal("source issue not retained after anchor fail")
						}
					}
				}
				if fault == "anchor-after-issue" {
					if _, e = policy.CurrentAuthorityGeneration(ctx, route.Key.SourceOperator, route.Key.Profile); e == nil {
						t.Fatal("ambiguous source reopened")
					}
				}
				return
			}
			if e != nil || result.Status != ACPResultStatusSuccess || len(result.Artifact) == 0 {
				t.Fatal("explicit approved acquire", e, result.Status)
			}
			digest := sha256.Sum256(result.Artifact)
			if _, e = policy.requestEvidence(a.ID, digest); e != nil {
				t.Fatal("actual request evidence", e)
			}
			br.RequestID[0] = 4
			deny(acquire(br, bs))
			ar.RequestID[0] = 5
			deny(acquire(ar, as))
			wrong := ar
			wrong.RequestID[0] = 6
			wrong.Key.ProofThumbprint[0] ^= 1
			wrong.Intent.ExpiresAt = now + 60
			deny(renew(wrong, digest, as))
			ar.RequestID[0] = 7
			ar.Intent.ExpiresAt = now + 60
			stale := digest
			stale[0] ^= 1
			deny(renew(ar, stale, as))
			ar.RequestID[0] = 8
			res, e := policy.DecideAuthority(ctx, renew(ar, digest, as))
			if e != nil || res.Status != ACPResultStatusSuccess {
				t.Fatal("valid renewal denied", e, res.Status)
			}
			next := sha256.Sum256(res.Artifact)
			if next == digest {
				t.Fatal("nonunique candidate")
			}
			ar.RequestID[0] = 9
			ar.Intent.ExpiresAt = now + 70
			deny(renew(ar, digest, as))
			after, e := store.observe(ctx, now)
			if e != nil {
				t.Fatal(e)
			}
			for _, row := range after.Rows {
				if row.Device.ID == a.ID {
					if row.GrantDigest != digest || row.Prepared == nil || row.Prepared.Digest != next || row.Prepared.Generation != 2 {
						t.Fatal("prepared successor did not preserve prior")
					}
				} else if row.Phase != desktopPolicyEnrolled {
					t.Fatal("sibling changed")
				}
			}
		})
	}
}
