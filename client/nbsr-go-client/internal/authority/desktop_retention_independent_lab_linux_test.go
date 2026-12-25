//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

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
	"strings"
	"testing"
	"time"
)

const retentionIndependentTestChild = "NBSR_TEST_INDEPENDENT_RETENTION_CHILD"

func TestRetentionIndependentChild(t *testing.T) {
	if os.Getenv(retentionIndependentTestChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, retentionAnchorMaxBytes+1))
	var req retentionIndependentRequest
	if e != nil || len(raw) > retentionAnchorMaxBytes || json.Unmarshal(raw, &req) != nil {
		t.Fatal("invalid private request")
	}
	canonical, _ := json.Marshal(req)
	if !bytes.Equal(raw, canonical) {
		t.Fatal("noncanonical private request")
	}
	root, e := os.Getwd()
	if e != nil {
		t.Fatal(e)
	}
	r, e := runRetentionIndependent(t.Context(), root, req, func(ctx context.Context) (uint64, uint64, error) {
		if ctx.Err() != nil {
			return 0, 0, ctx.Err()
		}
		at := uint64(time.Now().Unix())
		return at, at + 1, nil
	})
	if e != nil {
		fmt.Println("CLOCKROLE:DENIED")
		return
	}
	out, e := json.Marshal(r)
	if e != nil {
		t.Fatal(e)
	}
	fmt.Printf("CLOCKROLE:%s\n", out)
}

func TestRetentionIndependentProtectedProcess(t *testing.T) {
	if os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("isolated protected credential only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	root := idempotencyTestRoot(t)
	independent := filepath.Join(root, "independent")
	keys := filepath.Join(independent, "keys")
	if e := os.Mkdir(independent, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(keys, 0700); e != nil {
		t.Fatal(e)
	}
	ap, e := NewDesktopLabProtectedKey(filepath.Join(keys, "retention-anchor.key"))
	if e != nil {
		t.Fatal(e)
	}
	cp, e := NewDesktopLabProtectedKey(filepath.Join(keys, "retention-clock.key"))
	if e != nil || cp == ap {
		t.Fatal("distinct keys", e)
	}
	route, device, pub := multiPolicyFixture(t, 0x42)
	sp, sk, _ := ed25519.GenerateKey(rand.Reader)
	defer clear(sk)
	now := uint64(time.Now().Unix())
	device.CredentialNotBefore, device.CredentialExpiresAt = now-60, now+600
	source, state, e := provisionDesktopMultiPolicyStore(ctx, filepath.Join(root, "source"), filepath.Join(root, "source-floor"), route, [32]byte(sp), sk, now)
	if e != nil {
		t.Fatal(e)
	}
	currentFloor := func() SignedGenerationFloor {
		f, e := source.floor.Load(ctx, source.floor.sourceOperator, source.floor.profile)
		if e != nil {
			t.Fatal(e)
		}
		return f
	}
	c := retentionAnchorConfig{Scope: source.scope, SourceOperator: source.floor.sourceOperator, Profile: source.floor.profile, SourcePin: [32]byte(sp), AnchorPin: ap, ClockPin: cp}
	child := func(q retentionIndependentRequest, want bool) retentionIndependentReply {
		t.Helper()
		raw, e := json.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		exe, e := os.Executable()
		if e != nil {
			t.Fatal(e)
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRetentionIndependentChild$")
		cmd.Dir = independent
		cmd.Env = append(os.Environ(), retentionIndependentTestChild+"=1")
		cmd.Stdin = bytes.NewReader(raw)
		out, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatal("independent child process failure", e)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, "CLOCKROLE:") {
				continue
			}
			if line == "CLOCKROLE:DENIED" {
				if want {
					t.Fatal("unexpected independent role refusal")
				}
				return retentionIndependentReply{}
			}
			if !want {
				t.Fatal("unexpected independent role success")
			}
			var r retentionIndependentReply
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "CLOCKROLE:")), &r) != nil {
				t.Fatal("invalid independent reply")
			}
			return r
		}
		t.Fatal("missing explicit independent process response")
		return retentionIndependentReply{}
	}
	f := currentFloor()
	req := retentionIndependentRequest{Op: "provision", Config: c, Source: f}
	one := child(req, true)
	if one.Anchor == ([32]byte{}) || one.Clock == ([32]byte{}) || one.Record.Body.Clock.Sequence != 1 || !retentionRecordValid(c, one.Record) {
		t.Fatal("invalid first independent record")
	}
	oldAnchor, e := os.ReadFile(filepath.Join(independent, "anchor", retentionAnchorFile))
	if e != nil {
		t.Fatal(e)
	}
	oldClock, e := os.ReadFile(filepath.Join(independent, "clock", retentionDurableClockFile))
	if e != nil {
		t.Fatal(e)
	}
	state, e = source.enroll(ctx, state.Revision, now, device, pub)
	if e != nil {
		t.Fatal(e)
	}
	f2 := currentFloor()
	req = retentionIndependentRequest{Op: "advance", Config: c, Source: f2, Anchor: one.Anchor, Clock: one.Clock}
	two := child(req, true)
	if two.Record.Body.SourceRevision != state.Revision || two.Record.Body.Clock.Sequence != 2 || two.Anchor == one.Anchor || two.Clock == one.Clock || !retentionRecordValid(c, two.Record) {
		t.Fatal("advance after process restart")
	}
	child(req, false)
	req.Anchor, req.Clock = two.Anchor, two.Clock
	req.Source = f
	child(req, false)
	req.Source = f2
	ch := retentionClockChallenge{Scope: c.Scope, PriorPin: two.Anchor, SourceRevision: f2.Generation, SourceCheckpoint: f2.Checkpoint}
	if _, e = rand.Read(ch.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	req.Op, req.Challenge = "readback", ch
	three := child(req, true)
	if three.Anchor != two.Anchor || three.Clock == two.Clock || three.Readback.Clock.Sequence != 3 {
		t.Fatal("readback must preserve anchor and advance clock")
	}
	if _, e = verifyRetentionFreshReadback(c, f2, two.Anchor, ch, three.Readback); e != nil {
		t.Fatal("fresh signed readback", e)
	}
	child(req, false)
	req.Clock = three.Clock
	child(req, false) // repeated nonce cannot consume another signed clock sample
	if _, e = rand.Read(req.Challenge.Nonce[:]); e != nil {
		t.Fatal(e)
	}
	bad := req
	bad.Config.AnchorPin[0] ^= 1
	child(bad, false)
	// Only synthetic owned fixture files are replaced; the independently held latest pins remain unchanged.
	if e = os.WriteFile(filepath.Join(independent, "anchor", retentionAnchorFile), oldAnchor, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(independent, "clock", retentionDurableClockFile), oldClock, 0600); e != nil {
		t.Fatal(e)
	}
	child(req, false)
	t.Log("independent protected child reopen: durable sequence 1,2,3; stale/replayed/rotated and copied stale state rejected")
}
