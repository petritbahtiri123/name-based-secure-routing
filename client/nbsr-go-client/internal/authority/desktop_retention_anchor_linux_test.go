//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const retentionAnchorChildEnv = "NBSR_TEST_RETENTION_ANCHOR_CHILD"

type retentionAnchorChildInput struct {
	Directory, KeyPath string
	Config             retentionAnchorConfig
	Expected           [32]byte
}

func TestRetentionAnchorProtectedChild(t *testing.T) {
	if os.Getenv(retentionAnchorChildEnv) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	var in retentionAnchorChildInput
	if e != nil || len(raw) > 4096 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("invalid child input")
	}
	key, e := OpenDesktopLabProtectedKey(in.KeyPath, in.Config.AnchorPin)
	if e != nil {
		fmt.Println("NBSR_RETENTION_DENIED")
		return
	}
	defer clear(key)
	_, h, e := openRetentionAnchor(t.Context(), in.Directory, in.Config, key, in.Expected)
	if e != nil || h.Pin != in.Expected {
		fmt.Println("NBSR_RETENTION_DENIED")
		return
	}
	fmt.Println("NBSR_RETENTION_VERIFIED")
}
func TestDesktopRetentionAnchorProtectedProcess(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("isolated authorized systemd-creds only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	root := idempotencyTestRoot(t)
	keys := filepath.Join(root, "keys")
	if e := os.Mkdir(keys, 0700); e != nil {
		t.Fatal(e)
	}
	apath, cpath := filepath.Join(keys, "retention-anchor.key"), filepath.Join(keys, "retention-clock.key")
	ap, e := NewDesktopLabProtectedKey(apath)
	if e != nil {
		t.Fatal("retention anchor purpose", e)
	}
	cp, e := NewDesktopLabProtectedKey(cpath)
	if e != nil || cp == ap {
		t.Fatal("retention clock purpose", e)
	}
	anchorKey, e := OpenDesktopLabProtectedKey(apath, ap)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(anchorKey)
	clockKey, e := OpenDesktopLabProtectedKey(cpath, cp)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(clockKey)
	raw, e := os.ReadFile(apath)
	if e != nil {
		t.Fatal(e)
	}
	seed := anchorKey.Seed()
	if bytes.Contains(raw, seed) {
		t.Fatal("plaintext anchor seed")
	}
	clear(seed)
	alternate := filepath.Join(root, "other")
	if e = os.Mkdir(alternate, 0700); e != nil {
		t.Fatal(e)
	}
	wrong := filepath.Join(alternate, "retention-clock.key")
	if e = writeEnrollmentStateIntegrityBlobAtomically(wrong, raw); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenDesktopLabProtectedKey(wrong, ap); e == nil {
		t.Fatal("anchor credential accepted as clock role")
	}
	route, _, _ := multiPolicyFixture(t, 0x31)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	defer clear(sk)
	now := uint64(acpTestNow)
	source, _, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "source-floor"), route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
	if e != nil {
		t.Fatal(e)
	}
	c := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: ap, ClockPin: cp}
	// Synthetic interval from the independently keyed clock fixture; not external UTC evidence.
	clock := func(_ context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
		v := retentionClockSample{Challenge: ch, Sequence: 1, Lower: now, Upper: now + 1}
		v.Signature = [64]byte(ed25519.Sign(clockKey, retentionClockSigningBytes(v)))
		return v, nil
	}
	dir := filepath.Join(root, "anchor-store")
	_, head, e := provisionRetentionAnchor(ctx, dir, c, anchorKey, f, clock)
	if e != nil {
		t.Fatal(e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	child := func(input retentionAnchorChildInput, verdict string) {
		t.Helper()
		raw, e := json.Marshal(input)
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRetentionAnchorProtectedChild$", "-test.count=1")
		cmd.Env = append(os.Environ(), retentionAnchorChildEnv+"=1", "GORACE=atexit_sleep_ms=0")
		cmd.Stdin = bytes.NewReader(raw)
		out, e := cmd.CombinedOutput()
		if e != nil || !bytes.Contains(out, []byte(verdict+"\n")) {
			t.Fatal("protected child result", e, string(out))
		}
	}
	in := retentionAnchorChildInput{Directory: dir, KeyPath: apath, Config: c, Expected: head.Pin}
	child(in, "NBSR_RETENTION_VERIFIED")
	bad := in
	bad.Expected[0] ^= 1
	child(bad, "NBSR_RETENTION_DENIED")
	bad = in
	bad.KeyPath = cpath
	child(bad, "NBSR_RETENTION_DENIED")
	if e = os.Remove(filepath.Join(dir, retentionAnchorFile)); e != nil {
		t.Fatal(e)
	}
	child(in, "NBSR_RETENTION_DENIED")
}
