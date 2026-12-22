//go:build roadmap_fixture && (windows || linux)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/demo/internal/client"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
)

type protectedWorker struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
	dec    *json.Decoder
	cancel context.CancelFunc
	done   bool
}

func startProtectedWorker(t *testing.T, mode, dir string, profile *client.DesktopControlProfile) *protectedWorker {
	t.Helper()
	timeout := 30 * time.Second
	if runtime.GOOS == "linux" {
		timeout = 150 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDesktopPrivateProtectedWorkerRestart$", "desktop-protected-worker", mode, dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	w := &protectedWorker{cmd: cmd, in: in, dec: json.NewDecoder(out), cancel: cancel}
	t.Cleanup(func() {
		if !w.done {
			cancel()
			_ = cmd.Wait()
		}
	})
	if profile != nil {
		if err = json.NewEncoder(in).Encode(profile); err != nil {
			t.Fatal("profile IPC", err)
		}
	} else if mode == "open" {
		_ = in.Close()
	}
	return w
}
func (w *protectedWorker) ready(t *testing.T) {
	t.Helper()
	var reply desktopReply
	if err := w.dec.Decode(&reply); err != nil || reply.Status != "ok" || reply.State != "desktop-protected-profile" {
		t.Fatal("protected worker not ready", err)
	}
}
func (w *protectedWorker) call(t *testing.T, action string, words ...string) desktopReply {
	t.Helper()
	request := map[string]any{"action": action}
	if len(words) > 0 {
		request["words"] = words
	}
	if json.NewEncoder(w.in).Encode(request) != nil {
		t.Fatal("command pipe failed")
	}
	var r desktopReply
	if w.dec.Decode(&r) != nil {
		t.Fatal("reply pipe failed")
	}
	return r
}
func (w *protectedWorker) stop(t *testing.T) {
	t.Helper()
	if w.call(t, "quit").Status != "ok" {
		t.Fatal("quit refused")
	}
	_ = w.in.Close()
	if err := w.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	w.done = true
	w.cancel()
}
func (w *protectedWorker) rejected(t *testing.T) {
	t.Helper()
	var reply desktopReply
	if err := w.dec.Decode(&reply); err == nil && reply.Status == "ok" {
		t.Fatal("unsafe startup accepted")
	}
	_ = w.in.Close()
	if err := w.cmd.Wait(); err == nil {
		t.Fatal("invalid worker exited successfully")
	}
	w.done = true
	w.cancel()
}
func TestDesktopPrivateProtectedWorkerRestart(t *testing.T) {
	if runtime.GOOS == "linux" && os.Getenv("NBSR_TEST_SYSTEMD_CREDENTIAL") != "1" {
		t.Skip("requires explicitly authorized user-scoped systemd-creds host")
	}
	args := os.Args
	if len(args) >= 4 && args[len(args)-3] == "desktop-protected-worker" {
		handled, err := maybeDesktopControl([]string{"--internal-desktop-profile", args[len(args)-2], args[len(args)-1]})
		if !handled || err != nil {
			t.Fatal("private profile rejected")
		}
		return
	}
	t.Setenv("NBSR_DESKTOP_CONTROL_PRIVATE", "1")
	root := filepath.Join(testfixture.TempDir(t), "owned-profile")
	startProtectedWorker(t, "open", root, nil).rejected(t)
	first := startProtectedWorker(t, "provision", root, nil)
	first.ready(t)
	if got := first.call(t, "profile"); got.Status != "denied" {
		t.Fatal("unenrolled profile exported")
	}
	pair := first.call(t, "pair")
	if pair.Status != "ok" || pair.Receipt == nil {
		t.Fatal("pair failed")
	}
	if first.call(t, "operator", "approve", "C", pair.Receipt.Code, pair.Receipt.Fingerprint).Status != "ok" {
		t.Fatal("approval failed")
	}
	if got := first.call(t, "check"); got.State != "policy_denied" {
		t.Fatal("approval granted access", got.State)
	}
	if first.call(t, "operator", "grant", "C", "nbsr-demo-service-a-v1").Status != "ok" {
		t.Fatal("grant failed")
	}
	if got := first.call(t, "check"); got.State != "grant_verified" {
		t.Fatal("grant not verified", got.State)
	}
	receipt := first.call(t, "profile")
	if receipt.Status != "ok" || receipt.Profile == nil {
		t.Fatal("public profile missing")
	}
	trusted := receipt.Profile
	// Concurrent open is rejected without mutating the first running installation.
	startProtectedWorker(t, "open", root, trusted).rejected(t)
	if got := first.call(t, "check"); got.State != "grant_verified" {
		t.Fatal("concurrent open harmed running authority", got.State)
	}
	first.stop(t)
	wrong := *trusted
	wrong.ProofPin[0] ^= 1
	startProtectedWorker(t, "open", root, &wrong).rejected(t)
	wrong = *trusted
	wrong.Device.ID[0] ^= 1
	startProtectedWorker(t, "open", root, &wrong).rejected(t)
	startProtectedWorker(t, "provision", root, nil).rejected(t)
	second := startProtectedWorker(t, "open", root, trusted)
	second.ready(t)
	reopened := second.call(t, "profile")
	if reopened.Status != "ok" || reopened.Profile == nil || reopened.Profile.Device != trusted.Device || reopened.Profile.ProofPin != trusted.ProofPin || reopened.Profile.Source.Pins != trusted.Source.Pins || reopened.Profile.Source.Endpoint != trusted.Source.Endpoint || !bytes.Equal(reopened.Profile.Source.Certificate, trusted.Source.Certificate) {
		t.Fatal("trusted commissioning changed after restart")
	}
	if second.cmd.Process.Pid == first.cmd.Process.Pid {
		t.Fatal("not two processes")
	}
	if got := second.call(t, "pair"); got.Status != "error" {
		t.Fatal("reopened profile allowed pairing")
	}
	if got := second.call(t, "check"); got.Status != "ok" || got.State != "policy_denied" {
		t.Fatal("old grant reused", got.State)
	}
	if got := second.call(t, "operator", "status"); got.Message != "C gateway revocation pending; new grants denied." {
		t.Fatal("active use incorrectly confirmed", got.Message)
	}
	second.stop(t)
	if err := os.Remove(filepath.Join(root, "desktop-proof", "transport-proof.key")); err != nil {
		t.Fatal(err)
	}
	startProtectedWorker(t, "open", root, trusted).rejected(t)
	t.Log("private worker provision/open: same trusted profile, no re-pair, no new grant after restart; concurrent/wrong/missing profile refused")
}
