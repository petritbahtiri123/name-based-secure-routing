//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRetentionGatewayEvidenceV2(t *testing.T) {
	ctx := t.Context()
	root := idempotencyTestRoot(t)
	route, device, pub := multiPolicyFixture(t, 0x33)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	ap, ak, _ := ed25519.GenerateKey(rand.Reader)
	cp, ck, _ := ed25519.GenerateKey(rand.Reader)
	now := uint64(acpTestNow)
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "floor"), route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	getHead := func() SignedGenerationFloor {
		f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	config := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: [32]byte(ap), ClockPin: [32]byte(cp)}
	gc := wirepeer.RoadmapACPRetentionConfigV2{Scope: config.Scope, SourceOperator: config.SourceOperator, Profile: config.Profile, SourcePin: config.SourcePin, AnchorPin: config.AnchorPin, ClockPin: config.ClockPin}
	provider := func(seq, lower uint64) retentionClockProvider {
		return func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
			s := retentionClockSample{Challenge: ch, Sequence: seq, Lower: lower, Upper: lower + 1}
			s.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(s)))
			return s, nil
		}
	}
	anchor, first, e := provisionRetentionAnchor(ctx, filepath.Join(root, "anchor"), config, ak, getHead(), provider(1, now))
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	floor := getHead()
	head, e := anchor.advance(ctx, first.Pin, floor, provider(2, now+1))
	if e != nil {
		t.Fatal(e)
	}
	expected := wirepeer.RoadmapACPRetentionHeadV2{Floor: wirepeer.RoadmapACPRetentionFloorV2{SourceOperator: floor.SourceOperator, Profile: floor.Profile, Generation: uint64(floor.Generation), Checkpoint: [32]byte(floor.Checkpoint), SignedEvidence: floor.SignedEvidence}, Pin: head.Pin}
	ch, e := wirepeer.NewRoadmapACPRetentionChallengeV2(gc, expected, uint64(state.Revision))
	if e != nil {
		t.Fatal(e)
	}
	request := retentionClockChallenge{Scope: ch.Scope, PriorPin: ch.PriorPin, Nonce: ch.Nonce, SourceRevision: AuthorityGeneration(ch.SourceRevision), SourceCheckpoint: CheckpointDigest(ch.SourceCheckpoint)}
	proof, e := anchor.freshReadback(ctx, request, provider(3, now+2))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := json.Marshal(proof)
	if e != nil {
		t.Fatal(e)
	}
	observed, e := wirepeer.VerifyRoadmapACPRetentionV2(gc, expected, uint64(state.Revision), ch, raw, wirepeer.RoadmapACPRetentionClockFloorV2{})
	if e != nil || observed.Sequence != 3 || observed.Lower != now+2 {
		t.Fatal("gateway public verifier rejected real source proof", e)
	}
	assertDenied := func(label string, c wirepeer.RoadmapACPRetentionConfigV2, h wirepeer.RoadmapACPRetentionHeadV2, rev uint64, request wirepeer.RoadmapACPRetentionChallengeV2, wire []byte, previous wirepeer.RoadmapACPRetentionClockFloorV2) {
		t.Helper()
		if _, e := wirepeer.VerifyRoadmapACPRetentionV2(c, h, rev, request, wire, previous); e == nil {
			t.Fatal("gateway accepted " + label)
		}
	}
	zero := wirepeer.RoadmapACPRetentionClockFloorV2{}
	wrong := ch
	wrong.Nonce[0] ^= 1
	assertDenied("wrong nonce", gc, expected, uint64(state.Revision), wrong, raw, zero)
	wrongHead := expected
	wrongHead.Pin[0] ^= 1
	assertDenied("wrong pin", gc, wrongHead, uint64(state.Revision), ch, raw, zero)
	wrongHead = expected
	wrongHead.Floor.Checkpoint[0] ^= 1
	assertDenied("wrong floor", gc, wrongHead, uint64(state.Revision), ch, raw, zero)
	wrongConfig := gc
	wrongConfig.ClockPin[0] ^= 1
	assertDenied("wrong clock role", wrongConfig, expected, uint64(state.Revision), ch, raw, zero)
	assertDenied("wrong ACK revision", gc, expected, uint64(state.Revision)+1, ch, raw, zero)
	assertDenied("noncanonical bytes", gc, expected, uint64(state.Revision), ch, append(append([]byte{}, raw...), '\n'), zero)
	assertDenied("previously accepted clock sample", gc, expected, uint64(state.Revision), ch, raw, observed)
	tampered := proof
	tampered.Signature[0] ^= 1
	bad, _ := json.Marshal(tampered)
	assertDenied("altered readback signature", gc, expected, uint64(state.Revision), ch, bad, zero)
	for _, mode := range []string{"old sequence", "rollback", "wide interval"} {
		altered := proof
		switch mode {
		case "old sequence":
			altered.Clock.Sequence = 2
		case "rollback":
			altered.Clock.Lower = now
			altered.Clock.Upper = now + 1
		case "wide interval":
			altered.Clock.Upper = altered.Clock.Lower + 3
		}
		altered.Clock.Signature = [64]byte(ed25519.Sign(ck, retentionClockSigningBytes(altered.Clock)))
		altered.Signature = [64]byte(ed25519.Sign(ak, retentionReadbackSigningBytes(expected.Pin, altered.Clock)))
		rawBad, _ := json.Marshal(altered)
		assertDenied(mode, gc, expected, uint64(state.Revision), ch, rawBad, zero)
	}
}

const retentionRecoveryChildV2 = "NBSR_SYNTHETIC_RETENTION_RECOVERY_CHILD"

type retentionRecoveryInputV2 struct {
	Commit   wirepeer.RoadmapACPCommitRecoveryContext
	Dir      string
	Config   wirepeer.RoadmapACPRetentionConfigV2
	Expected []wirepeer.RoadmapACPRetentionExpectationV2
}

func exerciseRetentionRecoveryV2Process(ctx context.Context, r wirepeer.RoadmapACPCommitRecoveryContext, dir string, config wirepeer.RoadmapACPRetentionConfigV2, expected []wirepeer.RoadmapACPRetentionExpectationV2) error {
	raw, e := json.Marshal(retentionRecoveryInputV2{r, dir, config, expected})
	if e != nil {
		return e
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRetentionRecoveryV2PublicChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), retentionRecoveryChildV2+"=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(out, []byte("NBSR_RETENTION_RECOVERY_VERIFIED")) {
		return errors.New("public retention recovery rejected: " + string(out))
	}
	return nil
}
func TestRetentionRecoveryV2PublicChild(t *testing.T) {
	if os.Getenv(retentionRecoveryChildV2) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	var in retentionRecoveryInputV2
	if e != nil || len(raw) > 65536 || json.Unmarshal(raw, &in) != nil || (len(in.Expected) != 2 && len(in.Expected) != 6 && len(in.Expected) != 8) {
		t.Fatal("invalid public input")
	}
	got, e := wirepeer.VerifyRoadmapACPRetentionRecoveryV2(in.Commit, in.Dir, in.Config, in.Expected)
	if e != nil || len(got) != len(in.Expected) {
		t.Fatal("cold verification", e)
	}
	for i := 1; i < len(got); i++ {
		if got[i-1].Sequence >= got[i].Sequence {
			t.Fatal("clock sequence rollback")
		}
	}
	again, e := wirepeer.VerifyRoadmapACPRetentionRecoveryV2(in.Commit, in.Dir, in.Config, in.Expected)
	if e != nil || !reflect.DeepEqual(got, again) {
		t.Fatal("repeat public read changed", e)
	}
	deny := func(name string, r wirepeer.RoadmapACPCommitRecoveryContext, dir string, c wirepeer.RoadmapACPRetentionConfigV2, x []wirepeer.RoadmapACPRetentionExpectationV2) {
		t.Helper()
		if out, e := wirepeer.VerifyRoadmapACPRetentionRecoveryV2(r, dir, c, x); e == nil || len(out) != 0 {
			t.Fatal(name, "accepted")
		}
	}
	for _, mutate := range []func(*wirepeer.RoadmapACPRetentionExpectationV2){
		func(x *wirepeer.RoadmapACPRetentionExpectationV2) { x.RecordHash[0] ^= 1 },
		func(x *wirepeer.RoadmapACPRetentionExpectationV2) { x.HeadPin[0] ^= 1 },
		func(x *wirepeer.RoadmapACPRetentionExpectationV2) { x.Challenge.Nonce[0] ^= 1 },
		func(x *wirepeer.RoadmapACPRetentionExpectationV2) { x.ACK.Signature[0] ^= 1 },
		func(x *wirepeer.RoadmapACPRetentionExpectationV2) {
			m := *x.ACK.Proof.Body.ACP
			m.Owner[0] ^= 1
			x.ACK.Proof.Body.ACP = &m
		},
	} {
		x := append([]wirepeer.RoadmapACPRetentionExpectationV2(nil), in.Expected...)
		mutate(&x[0])
		deny("wrong expected record", in.Commit, in.Dir, in.Config, x)
	}
	deny("duplicate", in.Commit, in.Dir, in.Config, []wirepeer.RoadmapACPRetentionExpectationV2{in.Expected[0], in.Expected[0]})
	deny("reverse order", in.Commit, in.Dir, in.Config, []wirepeer.RoadmapACPRetentionExpectationV2{in.Expected[1], in.Expected[0]})
	deny("omitted", in.Commit, in.Dir, in.Config, in.Expected[:1])
	r := in.Commit
	r.Anchor.Revision--
	deny("stale gateway", r, in.Dir, in.Config, in.Expected)
	r = in.Commit
	r.Anchor.Checkpoint[0] ^= 1
	deny("checkpoint", r, in.Dir, in.Config, in.Expected)
	c := in.Config
	c.AnchorPin[0] ^= 1
	deny("anchor pin", in.Commit, in.Dir, c, in.Expected)
	c = in.Config
	c.ClockPin[0] ^= 1
	deny("clock pin", in.Commit, in.Dir, c, in.Expected)
	for _, mode := range []string{"absent", "truncated", "corrupt", "foreign", "extra"} {
		dir := t.TempDir()
		if e := os.Chmod(dir, 0700); e != nil {
			t.Fatal(e)
		}
		for i, x := range in.Expected {
			name := strconv.FormatUint(x.ACK.Proof.Body.Revision, 10)
			if mode == "absent" && i == 0 {
				continue
			}
			data, e := os.ReadFile(filepath.Join(in.Dir, name))
			if e != nil {
				t.Fatal(e)
			}
			if i == 0 {
				switch mode {
				case "truncated":
					data = data[:len(data)/2]
				case "corrupt":
					data[len(data)/2] ^= 1
				case "foreign":
					data, e = os.ReadFile(filepath.Join(in.Dir, strconv.FormatUint(in.Expected[1].ACK.Proof.Body.Revision, 10)))
					if e != nil {
						t.Fatal(e)
					}
				}
			}
			if e = os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
				t.Fatal(e)
			}
		}
		if mode == "extra" {
			if e = os.WriteFile(filepath.Join(dir, "foreign"), []byte("x"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		deny(mode, in.Commit, dir, in.Config, in.Expected)
	}
	t.Log("public recovery: exact two accepted records, malformed/foreign/missing/order/pin/checkpoint negatives")
	println("NBSR_RETENTION_RECOVERY_VERIFIED")
}
