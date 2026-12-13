package authority

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"path/filepath"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Local ceremony only. The operator's initial-only enrollment endpoint is
// unchanged. The parent test acts as the commissioning authority and supplies
// recovery approval for one exact request. No recovery protocol is inferred.
func TestDeviceSignerLifecycleFixture(t *testing.T) {
	f := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "idempotency.cbor"), nil)
	scope := FreshnessRequest{SourceOperator: f.request.Key.SourceOperator, Profile: f.request.Key.Profile}
	signer := func(key identity.Signer) identity.Signer {
		o := fixturePKCS11Observation(key, scope)
		return &deviceSigner{scope.SourceOperator, scope.Profile, key.KeyRef(), o.Binding.lookup(func(context.Context, PKCS11DeviceBinding) (PKCS11DeviceObservation, error) { return o, nil })}
	}
	exerciseDeviceLifecycle(t, f, func(generation uint64) (identity.Signer, [32]byte, [32]byte) {
		key, pub, kid := mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, byte(101+generation), generation)
		return signer(key), pub, kid
	}, signer(f.requestSigner))
}

func exerciseDeviceLifecycle(t *testing.T, f *sourceOperatorRuntimeFixture, successor func(uint64) (identity.Signer, [32]byte, [32]byte), currentSigner identity.Signer) {
	t.Helper()
	ctx := context.Background()
	now := f.now.Load()
	assertACP := func(request SignedACPRequest, accept bool) {
		t.Helper()
		before := f.authority.callCount()
		response := performRuntimeRequest(f.runtime, "/acp/authority", request.Body(), nil)
		if !accept {
			if response.Code != http.StatusUnauthorized || f.authority.callCount() != before {
				t.Fatalf("inactive key: status %d, decisions %d", response.Code, f.authority.callCount()-before)
			}
			return
		}
		if response.Code != http.StatusOK || f.authority.callCount() != before+1 || parseAndVerifyRuntimeACPResult(t, response.Body.Bytes(), f.acpSigner.public).Status != ACPResultStatusSuccess {
			t.Fatal("expected fresh signed ACP result")
		}
	}
	current := f.signed
	assertACP(current, true)
	initial := current
	for _, recovery := range []bool{false, true} {
		old := f.requestKey
		generation := old.KeyGeneration + 1
		stale := signedAuthorityRequestWithMarker(t, f, 0xf1, byte(generation))
		next, pub, kid := successor(generation)
		request := f.enrollmentRequest()
		request.RequestID[0] = byte(generation)
		request.DeadlineUnix = now + 1
		request.DeviceSigningKey = EnrollmentDeviceSigningKey{KeyID: kid, PublicKey: pub, Purpose: identity.PurposeDeviceACPRequest, Generation: generation, Thumbprint: next.KeyRef().Thumbprint}
		wire, err := SignEnrollmentRequest(ctx, request, next)
		if err != nil {
			t.Fatal(err)
		}
		verified, payload, err := ParseVerifiedEnrollmentRequest(wire, now)
		if err != nil || verified != request {
			t.Fatal("new key possession", err)
		}
		damaged := append([]byte(nil), wire...)
		damaged[len(damaged)-1] ^= 1
		if _, _, err := ParseVerifiedEnrollmentRequest(damaged, now); err == nil {
			t.Fatal("invalid new key proof")
		}
		// Fixture-only challenge, never submitted as an enrollment operation.
		challenge := append([]byte("stage9-fixture-transition-only\x00"), old.DeviceID[:]...)
		challenge = append(challenge, old.Thumbprint[:]...)
		challenge = append(challenge, wire...)
		if recovery {
			f.requestKey.Revoked = true
			assertACP(current, false)
			// Simulated independent administrator and single-use bootstrap.
			// The revoked device cannot approve its own replacement.
			admin, trusted, _ := mustRawResultSigner(t, 0x82)
			approval := ed25519.Sign(admin, challenge)
			spent := false
			consume := func(proof []byte, at uint64) bool {
				if spent || !f.requestKey.Revoked || at >= request.DeadlineUnix ||
					!ed25519.Verify(trusted[:], challenge, proof) {
					return false
				}
				spent = true
				return true
			}
			other, _, _ := mustRawResultSigner(t, 0x83)
			changed := append([]byte(nil), challenge...)
			changed[len(changed)-1] ^= 1
			if consume(nil, now) || consume(ed25519.Sign(other, challenge), now) ||
				consume(ed25519.Sign(admin, changed), now) || consume(approval, request.DeadlineUnix) ||
				!consume(approval, now) || consume(approval, now) {
				t.Fatal("recovery approval scope or replay")
			}
		} else {
			// Existing key endorses the exact signed candidate under a test-only label.
			proof, err := currentSigner.SignPurposeBound(ctx, identity.PurposeDeviceACPRequest, challenge)
			if err != nil || old.Revoked || !ed25519.Verify(old.PublicKey[:], appendEnrollmentRequestSignaturePayload(challenge), proof) {
				t.Fatal("old key possession", err)
			}
			challenge[len(challenge)-1] ^= 1
			if ed25519.Verify(old.PublicKey[:], appendEnrollmentRequestSignaturePayload(challenge), proof) {
				t.Fatal("substituted rotation target")
			}
		}

		// Reuse the verified signed result and identity checks before changing the
		// fixture resolver. This is not a replacement write to the enrollment store.
		result := validEnrollmentResultPayloadBoundToRequest(request, payload, EnrollmentStatusAccepted)
		result.RequestID = request.RequestID
		result.DeviceIdentity.ID = old.DeviceID
		result.DeviceIdentity.CredentialNotBefore = now
		issuer, issuerPublic, issuerID := mustRawResultSigner(t, 0x81)
		purpose, err := EnrollmentResultSigningPurpose()
		if err != nil {
			t.Fatal(err)
		}
		resolver := mustEnrollmentResultResolver(t, request, purpose, issuerPublic, issuerID)
		signed, err := signEnrollmentResultPayload(result, issuer, issuerID)
		if err != nil {
			t.Fatal(err)
		}
		accepted, _, err := ParseVerifiedEnrollmentResult(ctx, signed, request, payload, resolver, now)
		if err != nil {
			t.Fatal(err)
		}
		device, err := verifiedEnrollmentIdentity(request, accepted, now)
		if err != nil || device.ID != old.DeviceID || device.CredentialGeneration <= old.CredentialGeneration ||
			device.SigningKey.Generation <= old.KeyGeneration || device.SigningKey.Thumbprint == old.Thumbprint {
			t.Fatal("invalid successor", err)
		}
		candidate := cloneACPRequest(f.request)
		candidate.RequestID[0] = byte(generation)
		candidate.Device = device
		candidate.Key.DeviceGeneration = device.CredentialGeneration
		use, err := SignACPAcquireRequest(ctx, candidate, next, now)
		if err != nil {
			t.Fatal(err)
		}
		assertACP(use, false)
		f.requestKey.KID, f.requestKey.PublicKey, f.requestKey.Thumbprint = kid, pub, device.SigningKey.Thumbprint
		f.requestKey.KeyGeneration, f.requestKey.CredentialGeneration = generation, device.CredentialGeneration
		f.requestKey.CredentialNotBefore, f.requestKey.CredentialExpiresAt = device.CredentialNotBefore, device.CredentialExpiresAt
		f.requestKey.Revoked = false
		f.requestSigner = next
		currentSigner = next
		f.request = candidate
		assertACP(current, false)
		assertACP(stale, false)
		assertACP(use, true)
		current = use
	}
	assertACP(initial, false)
}
