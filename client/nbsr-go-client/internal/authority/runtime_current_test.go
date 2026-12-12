package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"strconv"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func wallStage6() uint64 { return uint64(time.Now().Unix()) }

func localEpoch(t *testing.T) uint64 {
	t.Helper()
	raw := os.Getenv("NBSR_STAGE6_CURRENT_EPOCH")
	start, err := strconv.ParseUint(raw, 10, 64)
	now := wallStage6()
	scope := os.Getenv("NBSR_STAGE6_PAIR")
	if (scope != "local" && !(scope == "vm" && os.Getenv("NBSR_STAGE6_MATRIX") != "")) || os.Getenv("NBSR_STAGE5_PAIR") != scope || err != nil || strconv.FormatUint(start, 10) != raw || start > now || now-start >= 24 {
		t.Fatal("invalid local commissioning epoch")
	}
	return start
}

func stage6ExactRequest(a AcquireRequest, v VerificationContext, device identity.DeviceIdentity) bool {
	v.Key.DeviceID, v.Key.DeviceGeneration = device.ID, device.CredentialGeneration
	return a.Workload == nil && a.Device == device && a.Key == v.Key && reflect.DeepEqual(a.Intent, v.Intent)
}

// Only the local operator test reads the public vector seed. The requester
// never supplies bytes to sign. Reuse the verified template and its headers.
func developmentGrantIssuer(t *testing.T, template ProviderGrant, start uint64) func(uint64) ([]byte, error) {
	t.Helper()
	if os.Getenv("NBSR_STAGE6_MATRIX") != "" {
		if localEpoch(t) != start {
			t.Fatal("matrix epoch")
		}
		wire, err := hex.DecodeString(os.Getenv("NBSR_STAGE6_GRANT"))
		if err != nil || len(wire) == 0 || len(wire) > 4096 {
			t.Fatal("matrix grant")
		}
		issuer := frozenIssuer(t)
		signed, err := parseRouteGrantSign1(wire)
		if err != nil || !sameKID(signed.kid, issuer.KID) || signed.verify(issuer.PublicKey) != nil {
			t.Fatal("invalid matrix issuer")
		}
		return func(now uint64) ([]byte, error) {
			if now < start || now-start >= 24 {
				return nil, ErrExpired
			}
			return bytes.Clone(wire), nil
		}
	}
	var seedFile []byte
	joined := os.Getenv("NBSR_STAGE6_PAIR") != ""
	if joined {
		if localEpoch(t) != start {
			t.Fatal("epoch mismatch")
		}
		var err error
		seedFile, err = os.ReadFile("/current/issuer.hex")
		if err != nil {
			t.Fatal("missing local test issuer")
		}
	} else {
		seedFile = readRepo(t, "vectors", "core-v0.2", "keys", "test-only-route-grant-ed25519-seed.hex")
	}
	if sha256.Sum256(seedFile) != mustHex32(t, "69cb65712b6e3b31d67de53e7eefa898027dc63e19f4f67ae0ae3e698a8fa0f8") {
		t.Fatal("unexpected development seed")
	}
	seed, err := hex.DecodeString(string(bytes.TrimSpace(seedFile)))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("invalid test key")
	}
	key := ed25519.NewKeyFromSeed(seed)
	issuer := frozenIssuer(t)
	original, err := parseRouteGrantSign1(template.ExactRouteGrant)
	if err != nil || !sameKID(original.kid, issuer.KID) || original.verify(issuer.PublicKey) != nil || !bytes.Equal(key.Public().(ed25519.PublicKey), issuer.PublicKey[:]) {
		t.Fatal("invalid fixture issuer")
	}
	return func(now uint64) ([]byte, error) {
		if !validUnixTime(start) || now < start || now >= start+60 {
			return nil, ErrExpired
		}
		decoded, err := decodeCBORExact(original.payload, defaultCBORLimits())
		fields, ok := decoded.(map[uint64]any)
		if err != nil || !ok || !keysZeroThrough(fields, 16) {
			return nil, ErrInvalidAuthority
		}
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
		// The joined fixture authorizes the interval from commissioning.
		// Never issue outside the signed currentness window.
		if joined {
			if now-start >= 24 {
				return nil, ErrExpired
			}
			now = start
		}
		fields[11], fields[12], fields[16] = now, start+60, nonce
		payload, err := encodeCBOR(fields)
		if err != nil {
			return nil, err
		}
		message, err := encodeCBOR([]any{"Signature1", original.protected, []byte{}, payload})
		if err != nil {
			return nil, err
		}
		return buildSign1Envelope(original.protected, payload, ed25519.Sign(key, message))
	}
}

func TestStage6CurrentHTTPGrant(t *testing.T) {
	route, intent, wire, start, stop := stage6HTTP(t, true)
	if !route.Ready() || intent.ExpiresAt != start+60 || wallStage6() >= intent.ExpiresAt {
		t.Fatal("missing live grant")
	}
	if os.Getenv("NBSR_STAGE6_NATIVE_CHECK") == "local" {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/artifacts/rust-stage3-live", "--ignored", "--exact", "connector_p2d::split::stage6_current_grant_from_go")
		cmd.Stdin = bytes.NewReader(wire)
		out, err := cmd.Output()
		if err != nil || !bytes.Contains(out, []byte("test result: ok. 1 passed; 0 failed;")) {
			t.Fatal("native grant check failed")
		}
	}
	stop()
}

func TestStage6IssuanceBoundaries(t *testing.T) {
	template, v, verifier, _, now := gatewayInputs(t)
	issue := developmentGrantIssuer(t, template, now)
	for _, invalid := range []uint64{now - 1, now + 60} {
		if _, err := issue(invalid); !errors.Is(err, ErrExpired) {
			t.Fatal("invalid clock accepted")
		}
	}
	claims := rawClaimsFromVerifiedForTest(v.Checkpoint)
	claims.IssuedAt, claims.FreshUntil = now, now+120
	v.Checkpoint = mustSealCheckpointForTest(t, claims)
	v.NowUnix = now
	first, err := issue(now)
	if err != nil {
		t.Fatal(err)
	}
	second, err := issue(now)
	if err != nil || bytes.Equal(first, second) {
		t.Fatal("nonce reuse")
	}
	template.ExactRouteGrant = first
	check := func(want error) {
		t.Helper()
		if _, err := verifier.VerifyRouteGrant(context.Background(), template, v); !errors.Is(err, want) {
			t.Fatalf("grant verification: %v, expected %v", err, want)
		}
	}
	check(nil)
	first[len(first)-1] ^= 1
	check(ErrSignatureFailure)
	template.ExactRouteGrant = second
	v.NowUnix = now + 59
	check(nil)
	v.NowUnix++
	check(ErrExpired)
	device := runtimeTestIdentity()
	a := AcquireRequest{Device: device, Key: v.Key, Intent: v.Intent}
	a.Key.DeviceID, a.Key.DeviceGeneration = device.ID, device.CredentialGeneration
	if !stage6ExactRequest(a, v, device) {
		t.Fatal("exact request rejected")
	}
	for _, change := range []func(*AcquireRequest){
		func(r *AcquireRequest) { r.Key.ProofThumbprint[0] ^= 1 },
		func(r *AcquireRequest) { r.Intent.PolicyHash[0] ^= 1 },
		func(r *AcquireRequest) { r.Intent.ExpiresAt++ },
		func(r *AcquireRequest) { r.Intent.TargetEdges = []string{"other.edge"} },
		func(r *AcquireRequest) { r.Device.ID[0] ^= 1 },
		func(r *AcquireRequest) { r.Workload = &identity.WorkloadPolicyContext{} },
	} {
		bad := a
		change(&bad)
		if stage6ExactRequest(bad, v, device) {
			t.Fatal("substitution accepted")
		}
	}
}
