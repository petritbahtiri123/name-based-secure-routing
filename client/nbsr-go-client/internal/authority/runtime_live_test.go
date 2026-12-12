package authority

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// Dedicated Linux development harness. The parent retains the independent
// digest while a one-shot enrollment process owns the only state writer.
func liveFixture() bool                      { return os.Getenv("NBSR_STAGE6_LIVE_TEST") != "" }
func validLiveWindow(start, now uint64) bool { return start > 0 && now >= start && now-start < 24 }
func allowedLiveEnrollment(got, want EnrollmentRequestPayload, pin string) bool {
	return got == want && pin == fmt.Sprintf("%x", sha256.Sum256(got.DeviceSigningKey.PublicKey[:]))
}
func liveEvidence(c CheckpointClaims) []byte {
	// The existing HTTP provider authenticates these exact artifact bytes in
	// the signed ACP result. This fixture has one immutable generation.
	raw, _ := json.Marshal(c)
	return append([]byte("stage6-checkpoint-v1\n"), raw...)
}

func liveGrantIssuer(start uint64, issuer IssuerRecord) func(uint64) ([]byte, error) {
	// Only the operator receives these supervisor descriptors. No key or
	// caller-selected payload travels on the issuance channel.
	in, out := os.NewFile(3, "controller-in"), os.NewFile(4, "controller-out")
	var used atomic.Bool
	return func(now uint64) ([]byte, error) {
		if !validLiveWindow(start, now) || !used.CompareAndSwap(false, true) {
			return nil, ErrNotReady
		}
		defer in.Close()
		defer out.Close()
		if _, err := fmt.Fprintln(out, "S6_ISSUE"); err != nil {
			return nil, ErrNotReady
		}
		raw, err := bufio.NewReaderSize(in, 8194).ReadSlice('\n')
		if err != nil || len(raw) < 3 || len(raw) > 8193 || !validLiveWindow(start, wallStage6()) {
			return nil, ErrInvalidAuthority
		}
		wire, err := hex.DecodeString(string(raw[:len(raw)-1]))
		if err != nil {
			return nil, ErrInvalidAuthority
		}

		signed, err := parseRouteGrantSign1(wire)
		if err != nil || !sameKID(signed.kid, issuer.KID) || signed.verify(issuer.PublicKey) != nil {
			return nil, ErrInvalidAuthority
		}
		return wire, nil
	}
}

type liveState struct {
	Identity []byte
	Floor    SignedGenerationFloor
}

func TestStage6EnrollmentWorker(t *testing.T) {
	if !liveFixture() || os.Getenv("NBSR_STAGE6_INIT_WORKER") != "1" {
		t.Skip("supervised enrollment only")
	}
	var info stage6Trust
	if json.NewDecoder(io.LimitReader(os.Stdin, 8192)).Decode(&info) != nil {
		t.Fatal("initial trust")
	}
	// Exclusive creation reserves the enrollment before any network request.
	f, err := os.OpenFile("enrollment.pending", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil || f.Close() != nil {
		t.Fatal("enrollment already attempted")
	}
	stage6Client(t, true, info, stage6TLS(t, info), nil, nil, true)
}

func persistLiveEnrollment(t *testing.T, want identity.DeviceIdentity, c CheckpointClaims, store *MemoryEnrollmentStateStore, floors *MemoryGenerationFloorStore) {
	ctx := context.Background()
	d, ok, err := store.Load(ctx)
	if err != nil || !ok || d != want {
		t.Fatal("wrong enrolled device")
	}
	b, err := encodeStoredEnrollmentDeviceIdentity(d)
	if err != nil {
		t.Fatal(err)
	}
	floor, err := floors.Load(ctx, c.SourceOperator, c.Profile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(liveState{b, floor})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile("enrollment.state", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.Write(raw)
	if err != nil || f.Sync() != nil || f.Close() != nil {
		t.Fatal("state write")
	}
	dir, err := os.Open(".")
	if err != nil || dir.Sync() != nil || dir.Close() != nil {
		t.Fatal("state sync")
	}
	fmt.Printf("%x\n", sha256.Sum256(raw))
}

func checkLiveState(raw []byte, pin string, want identity.DeviceIdentity, c CheckpointClaims) (SignedGenerationFloor, error) {
	var state liveState
	if len(raw) > 8192 || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin || json.Unmarshal(raw, &state) != nil {
		return SignedGenerationFloor{}, ErrFloorInvalid
	}
	d, err := parseStoredEnrollmentDeviceIdentity(state.Identity)
	expected := SignedGenerationFloor{SourceOperator: c.SourceOperator, Profile: c.Profile, Generation: c.Generation, Checkpoint: c.Digest, SignedEvidence: liveEvidence(c)}
	if err != nil || d != want || !sameSignedGenerationFloor(expected, state.Floor) {
		return SignedGenerationFloor{}, ErrFloorInvalid
	}
	return state.Floor, nil
}

func restoreLiveEnrollment(t *testing.T, info stage6Trust, want identity.DeviceIdentity, c CheckpointClaims, store *MemoryEnrollmentStateStore, floors *MemoryGenerationFloorStore) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestStage6EnrollmentWorker$", "-test.timeout=4s")
	cmd.Env = append(os.Environ(), "NBSR_STAGE6_INIT_WORKER=1")
	data, _ := json.Marshal(info)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	pin, tail, ok := bytes.Cut(out, []byte("\n"))
	if err != nil || !ok || string(tail) != "PASS\n" || len(pin) != 64 {
		t.Fatal("independent enrollment failed")
	}
	meta, err := os.Lstat("enrollment.state")
	if err != nil || !meta.Mode().IsRegular() || meta.Mode().Perm() != 0600 || meta.Size() > 8192 {
		t.Fatal("state path")
	}
	f, err := os.Open("enrollment.state")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(meta, actual) {
		t.Fatal("state identity")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil {
		t.Fatal(err)
	}
	floor, err := checkLiveState(raw, string(pin), want, c)
	if err != nil || floors.StoreHigher(ctx, floor) != nil || store.Store(ctx, want) != nil {
		t.Fatal("state restore")
	}
}

func TestStage6LiveInputs(t *testing.T) {
	f := &sourceOperatorRuntimeFixture{t: t}
	f.now.Store(100)
	f.requestSigner, f.requestKey.PublicKey, f.requestKey.KID = mustEnrollmentSigner(t, identity.PurposeDeviceACPRequest, 0x91, 4)
	f.request = validACPRequest(f.requestSigner.KeyRef())
	want := f.enrollmentRequest()
	pin := fmt.Sprintf("%x", sha256.Sum256(want.DeviceSigningKey.PublicKey[:]))
	wrong := want
	wrong.DeviceSigningKey.Generation++
	if !allowedLiveEnrollment(want, want, pin) || allowedLiveEnrollment(wrong, want, pin) || allowedLiveEnrollment(want, want, "") {
		t.Fatal("bootstrap pin")
	}
	if validLiveWindow(100, 99) || !validLiveWindow(100, 123) || validLiveWindow(100, 124) {
		t.Fatal("epoch")
	}
	d := runtimeTestIdentity()
	b, err := encodeStoredEnrollmentDeviceIdentity(d)
	if err != nil {
		t.Fatal(err)
	}
	c := CheckpointClaims{SourceOperator: d.SourceOperatorID, Profile: "profile", Generation: 2, Digest: CheckpointDigest{1}, IssuedAt: 100, FreshUntil: 124}
	floor := SignedGenerationFloor{SourceOperator: c.SourceOperator, Profile: c.Profile, Generation: c.Generation, Checkpoint: c.Digest, SignedEvidence: liveEvidence(c)}
	raw, _ := json.Marshal(liveState{b, floor})
	anchor := fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, err := checkLiveState(raw, anchor, d, c); err != nil {
		t.Fatal(err)
	}
	if _, err := checkLiveState(raw, "", d, c); err == nil {
		t.Fatal("missing anchor")
	}
	c.Generation++
	if _, err := checkLiveState(raw, anchor, d, c); err == nil {
		t.Fatal("old floor")
	}
	c.Generation--
	raw[0] ^= 1
	if _, err := checkLiveState(raw, anchor, d, c); err == nil {
		t.Fatal("altered state")
	}
}
