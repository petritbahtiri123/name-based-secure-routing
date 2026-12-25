//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func compactV3StoreFixture(t *testing.T) (compactRetentionProfileV3, compactV3Store, ed25519.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	p := compactV3TestProfile()
	pub, gate, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Gateway = [32]byte(pub)
	pub, anchor, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Anchor = [32]byte(pub)
	root := ownedWirepeerTestDir(t)
	cp, ap := filepath.Join(root, "compact-cp"), filepath.Join(root, "compact-head")
	if e = os.Mkdir(cp, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(ap, 0700); e != nil {
		t.Fatal(e)
	}
	return p, compactV3Store{cp, ap}, gate, anchor
}
func TestCompactV3ProtectedReservationStore(t *testing.T) {
	p, s, g, a := compactV3StoreFixture(t)
	signer := compactV3TestAnchor(p, a)
	initial, e := s.provision(t.Context(), p, g, signer)
	if e != nil || initial == ([32]byte{}) {
		t.Fatal("provision", e)
	}
	state, e := s.read(p, initial)
	if e != nil || state.Revision != 1 {
		t.Fatal("public read", e)
	}
	if _, e = s.provision(t.Context(), p, g, signer); e == nil {
		t.Fatal("reprovision")
	}
	if _, e = s.read(p, [32]byte{}); e == nil {
		t.Fatal("self-pinned genesis")
	}
	q := p
	q.Policy[0] ^= 1
	if _, e = s.read(q, initial); e == nil {
		t.Fatal("wrong profile")
	}
	wrong := initial
	wrong[0] ^= 1
	if _, e = s.read(p, wrong); e == nil {
		t.Fatal("wrong external pin")
	}
	next, changed, e := s.reserve(t.Context(), p, initial, g, signer, p.Owners[0], compactV3Pending, [32]byte{81})
	if e != nil || !changed || next == initial {
		t.Fatal("reserve", e)
	}
	state, e = s.read(p, next)
	if e != nil || state.Revision != 2 || state.Owners[0].Pending.Reference != ([32]byte{81}) {
		t.Fatal("durable reservation", e)
	}
	extra := filepath.Join(s.AnchorDir, "foreign-evidence")
	if e = os.WriteFile(extra, []byte("not a profile record"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = s.read(p, next); e == nil {
		t.Fatal("unexpected physical record accepted")
	}
	if e = os.Remove(extra); e != nil {
		t.Fatal(e)
	}
	if _, e = (compactV3Store{s.CheckpointDir, s.CheckpointDir}).read(p, next); e == nil {
		t.Fatal("aliased roles accepted")
	}
	oldBytes, e := readColdCheckpoint(s.CheckpointDir)
	if e != nil {
		t.Fatal(e)
	}
	retry, changed, e := s.reserve(t.Context(), p, next, g, signer, p.Owners[0], compactV3Pending, [32]byte{81})
	if e != nil || changed || retry != next {
		t.Fatal("idempotence", e)
	}
	again, e := readColdCheckpoint(s.CheckpointDir)
	if e != nil || !bytes.Equal(oldBytes, again) {
		t.Fatal("repeat write", e)
	}
	if _, _, e = s.reserve(t.Context(), p, initial, g, signer, p.Owners[1], compactV3Pending, [32]byte{82}); e == nil {
		t.Fatal("rollback CAS")
	}
	if _, _, e = s.reserve(t.Context(), p, next, a, signer, p.Owners[1], compactV3Pending, [32]byte{82}); e == nil {
		t.Fatal("wrong role accepted")
	}
	lock := filepath.Join(s.CheckpointDir, compactV3WriterLock)
	if e = os.WriteFile(lock, []byte("held"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.reserve(t.Context(), p, next, g, signer, p.Owners[1], compactV3Pending, [32]byte{82}); e == nil {
		t.Fatal("concurrent/stale writer")
	}
	if raw, e := os.ReadFile(lock); e != nil || string(raw) != "held" {
		t.Fatal("foreign lock touched", e)
	}
	if e = os.Remove(lock); e != nil {
		t.Fatal(e)
	}
	terminal, changed, e := s.reserve(t.Context(), p, next, g, signer, p.Owners[0], compactV3Terminal, [32]byte{83})
	if e != nil || !changed {
		t.Fatal("terminal", e)
	}
	st, e := s.read(p, terminal)
	if e != nil || st.Owners[0].Pending.Reference != ([32]byte{81}) || st.Owners[0].Terminal.Reference != ([32]byte{83}) || st.Owners[1] != state.Owners[1] {
		t.Fatal("terminal reservation changed unrelated slot or dropped pending", e)
	}
	cp, e := readColdCheckpoint(s.CheckpointDir)
	if e != nil {
		t.Fatal(e)
	}
	hp, e := readColdCheckpoint(s.AnchorDir)
	if e != nil {
		t.Fatal(e)
	}
	// Deliberate signed partial publication: checkpoint changed but independent
	// expected head remains original. No automatic recovery or self-pin.
	proposed, _, e := compactV3Reserve(p, st, p.Owners[1], compactV3History, [32]byte{84})
	if e != nil {
		t.Fatal(e)
	}
	cr, ar, pin, e := compactV3Records(t.Context(), p, terminal, proposed, g, signer)
	if e != nil {
		t.Fatal(e)
	}
	if e = writeColdCheckpoint(s.CheckpointDir, cr); e != nil {
		t.Fatal(e)
	}
	if _, e = s.read(p, terminal); e == nil {
		t.Fatal("partial publication accepted")
	}
	if _, e = s.read(p, pin); e == nil {
		t.Fatal("unpublished anchor accepted")
	}
	if _, _, e = s.reserve(t.Context(), p, terminal, g, signer, p.Owners[1], compactV3History, [32]byte{84}); e == nil {
		t.Fatal("reconstruct on mismatch")
	}
	if e = writeColdCheckpoint(s.AnchorDir, ar); e != nil {
		t.Fatal(e)
	}
	if _, e = s.read(p, terminal); e == nil {
		t.Fatal("old pin accepted")
	}
	if _, e = s.read(p, pin); e != nil {
		t.Fatal("exact externally held new pin rejected", e)
	}
	// Restore both OLD authentic signed bytes: newer independent pin rejects rollback.
	if e = writeColdCheckpoint(s.CheckpointDir, cp); e != nil {
		t.Fatal(e)
	}
	if e = writeColdCheckpoint(s.AnchorDir, hp); e != nil {
		t.Fatal(e)
	}
	if _, e = s.read(p, pin); e == nil {
		t.Fatal("rollback accepted")
	}
	// Corrupt/truncated/oversize record at old expected historical pin.
	for _, raw := range [][]byte{hp[:len(hp)/2], append(append([]byte(nil), hp...), byte(' ')), bytes.Repeat([]byte{'x'}, compactV3SignedMaxBytes+1)} {
		if e = writeColdCheckpoint(s.AnchorDir, raw); e != nil {
			t.Fatal(e)
		}
		if _, e = s.read(p, terminal); e == nil {
			t.Fatal("corrupt evidence accepted")
		}
	}
}

func TestCompactV3StoreConcurrentCAS(t *testing.T) {
	p, s, g, a := compactV3StoreFixture(t)
	signer := compactV3TestAnchor(p, a)
	initial, e := s.provision(t.Context(), p, g, signer)
	if e != nil {
		t.Fatal(e)
	}
	type outcome struct {
		pin     [32]byte
		changed bool
		err     error
		index   int
	}
	start := make(chan struct{})
	completed := make(chan outcome, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			<-start
			pin, changed, e := s.reserve(t.Context(), p, initial, g, signer, p.Owners[i], compactV3History, [32]byte{66, byte(i + 1)})
			completed <- outcome{pin, changed, e, i}
		}(i)
	}
	close(start)
	var won outcome
	count := 0
	for i := 0; i < 2; i++ {
		got := <-completed
		if got.err == nil {
			if !got.changed {
				t.Fatal("success without new state")
			}
			won = got
			count++
		} else if got.pin != ([32]byte{}) || got.changed {
			t.Fatal("uncertain failure exposed pin")
		}
	}
	if count != 1 {
		t.Fatal("CAS accepted neither or both", count)
	}
	got, e := s.read(p, won.pin)
	if e != nil || got.Revision != 2 || got.Owners[won.index].History[0].Reference != ([32]byte{66, byte(won.index + 1)}) || got.Owners[1-won.index].History[0] != (compactV3Slot{}) {
		t.Fatal("CAS wrong owner", e)
	}
	if _, e = s.read(p, initial); e == nil {
		t.Fatal("stale expected pin")
	}
	// Read in a fresh process, only public profile and expected pin cross the boundary.
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	input, e := json.Marshal(compactV3PublicInput{p, s, won.pin, got})
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^TestCompactV3PublicReadWorker$", "-test.count=1")
	cmd.Env = append(os.Environ(), "NBSR_COMPACT_V3_PUBLIC_READ=1", "GORACE=atexit_sleep_ms=0")
	cmd.Stdin = bytes.NewReader(input)
	response, e := cmd.CombinedOutput()
	if e != nil || !bytes.Contains(response, []byte("NBSR_COMPACT_PUBLIC_VERIFIED")) {
		t.Fatal("fresh public process", e, string(response))
	}
}

type compactV3PublicInput struct {
	Profile  compactRetentionProfileV3
	Store    compactV3Store
	Expected [32]byte
	State    compactV3Reservations
}

func TestCompactV3PublicReadWorker(t *testing.T) {
	if os.Getenv("NBSR_COMPACT_V3_PUBLIC_READ") != "1" {
		t.Skip("child-only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, compactV3SignedMaxBytes+1))
	var in compactV3PublicInput
	if e != nil || len(raw) > compactV3SignedMaxBytes || json.Unmarshal(raw, &in) != nil {
		t.Fatal("invalid input")
	}
	got, e := in.Store.read(in.Profile, in.Expected)
	if e != nil || got != in.State {
		t.Fatal("public recovery", e)
	}
	wrong := in.Expected
	wrong[0] ^= 1
	if _, e = in.Store.read(in.Profile, wrong); e == nil {
		t.Fatal("wrong expected head")
	}
	fmt.Println("NBSR_COMPACT_PUBLIC_VERIFIED")
}

// Test-only separate anchor role. Its expected pin/revision originates
// in that role, not in the gateway request. This is not independent durable
// storage or physical UTC; the gateway sees only signed bytes.
func compactV3TestAnchor(p compactRetentionProfileV3, key ed25519.PrivateKey) compactV3AnchorProvider {
	var mu sync.Mutex
	var pin [32]byte
	var rev uint64
	return func(ctx context.Context, r compactV3AnchorRequest) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		raw, e := compactV3SignAnchorRequest(p, r, pin, rev, key)
		if e == nil {
			pin = sha256.Sum256(raw)
			rev = r.Anchor.Revision
		}
		return raw, e
	}
}
func TestCompactV3ExternalAnchorRejectsInvalidResponse(t *testing.T) {
	for _, mode := range []string{"bad-key", "wrong-head", "wrong-checkpoint", "wrong-profile", "wrong-revision", "tampered", "late"} {
		t.Run(mode, func(t *testing.T) {
			p, s, g, a := compactV3StoreFixture(t)
			signer := compactV3TestAnchor(p, a)
			initial, e := s.provision(t.Context(), p, g, signer)
			if e != nil {
				t.Fatal(e)
			}
			before, e := readColdCheckpoint(s.CheckpointDir)
			if e != nil {
				t.Fatal(e)
			}
			beforeHead, e := readColdCheckpoint(s.AnchorDir)
			if e != nil {
				t.Fatal(e)
			}
			bad := func(ctx context.Context, r compactV3AnchorRequest) ([]byte, error) {
				b := r.Anchor
				switch mode {
				case "bad-key":
					return compactV3Sign("anchor", b, g)
				case "wrong-head":
					b.Previous[0] ^= 1
				case "wrong-checkpoint":
					b.Checkpoint[0] ^= 1
				case "wrong-profile":
					b.Profile[0] ^= 1
				case "wrong-revision":
					b.Revision++
				case "tampered":
					raw, e := compactV3Sign("anchor", b, a)
					if e != nil {
						return nil, e
					}
					raw[len(raw)/2] ^= 1
					return raw, nil
				case "late":
					<-ctx.Done() // cooperating provider only, no arbitrary preemption
				}
				return compactV3Sign("anchor", b, a)
			}
			ctx := t.Context()
			stop := func() {}
			if mode == "late" {
				ctx, stop = context.WithTimeout(ctx, 20*time.Millisecond)
			}
			got, changed, e := s.reserve(ctx, p, initial, g, bad, p.Owners[0], compactV3Pending, [32]byte{25})
			stop()
			if e == nil || changed || got != ([32]byte{}) {
				t.Fatal("invalid anchor response published", mode)
			}
			cp, e := readColdCheckpoint(s.CheckpointDir)
			if e != nil || !bytes.Equal(cp, before) {
				t.Fatal("checkpoint changed", e)
			}
			ap, e := readColdCheckpoint(s.AnchorDir)
			if e != nil || !bytes.Equal(ap, beforeHead) {
				t.Fatal("anchor changed", e)
			}
			if _, e = s.read(p, initial); e != nil {
				t.Fatal("prior public evidence lost", e)
			}
		})
	}
}

// A published candidate is not an accepted source head until independent
// confirmation. With an uncertain confirmation, no next proposal is issued.
func TestCompactV3PublishedConfirmationFence(t *testing.T) {
	p, s, g, a := compactV3StoreFixture(t)
	signer := compactV3TestAnchor(p, a)
	j := compactV3JoinedDurable{store: s, profile: p}
	count := 0
	j.confirm = func(ctx context.Context, old, new RoadmapCompactV3RecoveryContext, st RoadmapCompactV3Reservations) error {
		count++
		if new.Profile != p || new.Expected == old.Expected || st.Revision != uint64(count) {
			t.Fatal("wrong confirmation")
		}
		// Publication and writer unlock precede callback.
		if _, e := os.Stat(filepath.Join(s.CheckpointDir, compactV3WriterLock)); !os.IsNotExist(e) {
			t.Fatal("writer still held")
		}
		if got, e := ReadRoadmapCompactV3Promotion(new); e != nil || got != st {
			t.Fatal("publication not readable", e)
		}
		if _, e := ReadRoadmapCompactV3Promotion(old); e == nil {
			t.Fatal("prior still accepted")
		}
		if count == 2 {
			return errLiveLab
		}
		return nil
	}
	pin, e := s.provision(t.Context(), p, g, signer)
	if e != nil {
		t.Fatal(e)
	}
	if e = j.confirmPublished(t.Context(), p, [32]byte{}, pin); e != nil {
		t.Fatal(e)
	}
	j.pin = pin
	next, changed, e := s.reserve(t.Context(), p, pin, g, signer, p.Owners[0], compactV3Pending, [32]byte{77})
	if e != nil || !changed {
		t.Fatal(e)
	}
	if e = j.confirmPublished(t.Context(), p, pin, next); e == nil || !j.quarantined || j.pin != pin {
		t.Fatal("unconfirmed candidate advanced")
	}
	if e = j.confirmPublished(t.Context(), p, pin, next); e == nil || count != 2 {
		t.Fatal("implicit retry")
	}
	if e = j.complete(t.Context(), 2, 1, 0, func(context.Context, RoadmapCompactV3RecoveryContext, RoadmapCompactV3Reservations) error { return nil }); e == nil {
		t.Fatal("quarantined completion")
	}
	if _, e = s.read(p, next); e != nil {
		t.Fatal("published evidence lost", e)
	}
}
