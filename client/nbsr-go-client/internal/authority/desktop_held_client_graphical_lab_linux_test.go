//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type heldApplicationTestUI interface {
	invoke(*testing.T, string, func() (heldClientReply, uint64, error)) heldClientReply
}

type heldGraphicalTestUI struct {
	process              *heldSupervisorFrontendProcess
	request              chan heldPublicTestRequest
	ctx                  context.Context
	env                  []string
	xdo, window, capture string
	seq                  int
}

func startHeldGraphicalTestUI(t *testing.T, ctx context.Context, root string, i int) *heldGraphicalTestUI {
	t.Helper()
	if root == "" || !filepath.IsAbs(root) || filepath.Dir(os.Getenv("NBSR_COMMISSIONED_CLIENT_BINARY_TEST")) != root {
		t.Fatal("exact installed package required")
	}
	frontend, e := hex.DecodeString(os.Getenv("NBSR_HELD_PUBLIC_FRONTEND_SHA256"))
	pairing, e2 := hex.DecodeString(os.Getenv("NBSR_HELD_PUBLIC_PAIRING_SHA256"))
	if e != nil || e2 != nil || len(frontend) != 32 || len(pairing) != 32 {
		t.Fatal("exact public pins required")
	}
	display := os.Getenv(fmt.Sprintf("NBSR_HELD_GRAPHICAL_DISPLAY_%d", i))
	auth := os.Getenv(fmt.Sprintf("NBSR_HELD_GRAPHICAL_AUTH_%d", i))
	xdo := os.Getenv("NBSR_HELD_GRAPHICAL_XDO")
	lib := os.Getenv("NBSR_HELD_GRAPHICAL_LIB")
	capture := os.Getenv("NBSR_HELD_GRAPHICAL_CAPTURE_DIR")
	if !regexp.MustCompile("^:[0-9]{2}$").MatchString(display) || !filepath.IsAbs(auth) || !filepath.IsAbs(xdo) || !filepath.IsAbs(lib) || !filepath.IsAbs(capture) {
		t.Fatal("private virtual display required")
	}
	b, e := os.ReadFile(xdo)
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != os.Getenv("NBSR_HELD_GRAPHICAL_XDO_SHA256") {
		t.Fatal("xdotool pin mismatch")
	}
	if f, e := os.Stat(auth); e != nil || f.Mode().Perm() != 0600 || !f.Mode().IsRegular() {
		t.Fatal("virtual display authorization unavailable")
	}
	t.Setenv("XAUTHORITY", auth)
	p := &heldGraphicalTestUI{ctx: ctx, request: make(chan heldPublicTestRequest), env: []string{"DISPLAY=" + display, "XAUTHORITY=" + auth, "LD_LIBRARY_PATH=" + lib}, xdo: xdo, capture: filepath.Join(capture, fmt.Sprintf("%s-client-%d", strings.ReplaceAll(t.Name(), "/", "-"), i))}
	proc, e := startHeldSupervisorFrontend(ctx, heldSupervisorFrontendPins{Root: root, Frontend: [32]byte(frontend), Pairing: [32]byte(pairing)}, "view", display, nil, nil, func(c context.Context, op string) (heldClientReply, uint64, error) {
		rq := heldPublicTestRequest{op: op, result: make(chan heldPublicTestResult, 1)}
		select {
		case p.request <- rq:
		case <-c.Done():
			return heldClientReply{}, 0, c.Err()
		}
		select {
		case r := <-rq.result:
			return r.reply, r.seq, r.err
		case <-c.Done():
			return heldClientReply{}, 0, c.Err()
		}
	})
	if e != nil {
		t.Fatal("graphical launcher", e)
	}
	p.process = proc
	t.Cleanup(proc.close)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		out, e := p.command(p.xdo, "search", "--onlyvisible", "--name", "^NBSR .* isolated application lab$")
		if e == nil {
			ids := strings.Fields(string(out))
			if len(ids) != 1 {
				t.Fatal("expected one owned visible lab window")
			}
			if _, e := strconv.ParseUint(ids[0], 10, 64); e != nil {
				t.Fatal("invalid window id")
			}
			p.window = ids[0]
			break
		}
		select {
		case <-proc.done:
			t.Fatal("GUI exited", proc.err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
	}
	if p.window == "" {
		t.Fatal("GUI window never mapped")
	}
	p.screenshot(t, "ready")
	return p
}

func (p *heldGraphicalTestUI) command(path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = p.env
	return cmd.Output()
}

type heldGraphicalButton struct{ x, y, w, h int }

// X11 window tree reports the actual rendered child geometry. The four
// bottom buttons must be equal-sized, contiguous and in the exact visual order.
func heldGraphicalButtons(tree string) ([]heldGraphicalButton, error) {
	pattern := regexp.MustCompile(`(?m)^[ \t]*0x[0-9a-f]+ \(has no name\): \(\)\s+([0-9]+)x([0-9]+)\+([0-9]+)\+([0-9]+)\s+\+([0-9]+)\+([0-9]+)[ \t]*$`)
	var all []heldGraphicalButton
	for _, m := range pattern.FindAllStringSubmatch(tree, -1) {
		var v [6]int
		for i := range v {
			v[i], _ = strconv.Atoi(m[i+1])
		}
		if v[0] >= 100 && v[1] >= 20 && v[1] <= 48 {
			all = append(all, heldGraphicalButton{v[4], v[5], v[0], v[1]})
		}
	}
	if len(all) < 4 {
		return nil, ErrBindingMismatch
	}
	sort.Slice(all, func(i, j int) bool { return all[i].y < all[j].y })
	b := all[len(all)-4:]
	for i := range b {
		if b[i].x != b[0].x || b[i].w != b[0].w || b[i].h != b[0].h || b[i].x < 0 || b[i].y < 0 || b[i].x+b[i].w > 800 || b[i].y+b[i].h > 600 {
			return nil, ErrBindingMismatch
		}
		if i > 0 && b[i].y-b[i-1].y != b[i].h+6 {
			return nil, ErrBindingMismatch
		}
	}
	return b, nil
}
func (p *heldGraphicalTestUI) screenshot(t *testing.T, stage string) {
	t.Helper()
	out, e := p.command("/usr/bin/xwd", "-silent", "-id", p.window)
	if e != nil || len(out) < 100 || len(out) > 3<<20 {
		t.Fatal("GUI screenshot unavailable", e)
	}
	file := fmt.Sprintf("%s-%02d-%s.xwd", p.capture, p.seq, stage)
	f, e := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	n, e := f.Write(out)
	ce := f.Close()
	if e != nil || ce != nil || n != len(out) {
		t.Fatal("screenshot write")
	}
}
func (p *heldGraphicalTestUI) invoke(t *testing.T, op string, actual func() (heldClientReply, uint64, error)) heldClientReply {
	t.Helper()
	tree, e := p.command("/usr/bin/xwininfo", "-tree", "-id", p.window)
	if e != nil {
		t.Fatal("rendered button layout unavailable", e)
	}
	b, e := heldGraphicalButtons(string(tree))
	if e != nil {
		t.Fatal("unrecognized graphical layout", e)
	}
	idx, ok := map[string]int{"open": 0, "read": 1, "additional": 2, "quit": 3}[op]
	if !ok {
		t.Fatal("invalid graphical action")
	}
	button := b[idx]
	if _, e = p.command(p.xdo, "mousemove", strconv.Itoa(button.x+button.w/2), strconv.Itoa(button.y+button.h/2), "click", "1"); e != nil {
		t.Fatal("X11 click failed", e)
	}
	var req heldPublicTestRequest
	select {
	case req = <-p.request:
	case <-p.process.done:
		t.Fatal("GUI ended before clicked request", p.process.err)
	case <-p.ctx.Done():
		t.Fatal("graphical action timeout")
	case <-time.After(3 * time.Second):
		t.Fatal("click did not generate expected public action", op)
	}
	if req.op != op {
		req.result <- heldPublicTestResult{err: ErrBindingMismatch}
		t.Fatal("wrong GUI control clicked", req.op, op)
	}
	r, seq, e := actual()
	req.result <- heldPublicTestResult{r, seq, e}
	if e != nil {
		t.Fatal("real graphical action failed", e)
	}
	p.seq++
	if op == "quit" {
		select {
		case <-p.process.done:
			if p.process.err != nil {
				t.Fatal("GUI cleanup", p.process.err)
			}
		case <-p.ctx.Done():
			t.Fatal("GUI cleanup timed out")
		}
	} else {
		// Wait for Tk's scheduled poll to render. The next click independently
		// verifies the actual action was enabled; screenshots are reviewed.
		select {
		case <-p.process.done:
			t.Fatal("GUI exited", p.process.err)
		case <-p.ctx.Done():
			t.Fatal(p.ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
		p.screenshot(t, op)
	}
	t.Logf("GUI_CLICK_PASS %s %s", op, r.State)
	return r
}

func TestHeldGraphicalButtonsLayout(t *testing.T) {
	tree := `0x200010 (has no name): ()  380x31+20+287  +20+287
0x20000f (has no name): ()  380x31+20+250  +20+250
0x20000e (has no name): ()  380x31+20+213  +20+213
0x20000d (has no name): ()  380x31+20+176  +20+176
0x20000b (has no name): ()  273x22+20+113  +20+113`
	b, e := heldGraphicalButtons(tree)
	if e != nil || len(b) != 4 || b[0].y != 176 || b[3].y != 287 {
		t.Fatal("valid virtual layout failed", e)
	}
	if _, e = heldGraphicalButtons(strings.Replace(tree, "380x31+20+250", "380x29+20+250", 1)); e == nil {
		t.Fatal("ambiguous layout accepted")
	}
}

// Run before the long application proof so a virtual-display or toolchain
// error cannot consume a full commission/revocation cycle. Not application evidence.
func TestHeldGraphicalFrontendPreflight(t *testing.T) {
	if os.Getenv("NBSR_HELD_GRAPHICAL_CAPTURE_DIR") == "" {
		t.Skip("approved isolated virtual displays required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		ui := startHeldGraphicalTestUI(t, ctx, os.Getenv("NBSR_HELD_PUBLIC_PYTHON_DIR"), i)
		ui.invoke(t, "quit", func() (heldClientReply, uint64, error) {
			return heldClientReply{Seq: 1, State: "disconnected"}, 1, nil
		})
	}
}
