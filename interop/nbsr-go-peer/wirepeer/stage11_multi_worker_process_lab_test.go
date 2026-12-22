//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Private pipe vocabulary for the opt-in lab binary. No public admin listener.
type splitMultiIPC struct {
	splitMultiReply
	Capability  string `json:",omitempty"`
	Endpoint    string `json:",omitempty"`
	Instance    string `json:",omitempty"`
	StreamProof string `json:",omitempty"`
	Digest      string `json:",omitempty"`
}

func splitMultiIPCOp(op string) splitMultiIPC {
	return splitMultiIPC{splitMultiReply: splitMultiReplyOp(op)}
}

type splitMultiChild struct {
	cmd     *exec.Cmd
	in      io.WriteCloser
	decoder *json.Decoder
	done    bool
	cancel  context.CancelFunc
}

func splitMultiStartChild(t *testing.T, binary, role string) *splitMultiChild {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	dir := t.TempDir()
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestMultiEnrollmentWorker$", "-test.timeout=30s")
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "TEMP=" + dir, "TMP=" + dir, "NBSR_MULTI_LAB_ROLE=" + role, "NBSR_MULTI_LAB_LOOPBACK=1"}
	if win := os.Getenv("SystemRoot"); win != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+win)
	}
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
	child := &splitMultiChild{cmd: cmd, in: in, decoder: json.NewDecoder(out), cancel: cancel}
	t.Cleanup(func() {
		if !child.done {
			cancel()
			_ = cmd.Wait()
		}
	})
	return child
}
func (c *splitMultiChild) read(t *testing.T, op string) splitMultiIPC {
	t.Helper()
	var r splitMultiIPC
	if err := c.decoder.Decode(&r); err != nil {
		t.Fatal("worker response not verified", err)
	}
	if r.Op != op {
		t.Fatalf("worker response %q; expected %q", r.Op, op)
	}
	return r
}
func (c *splitMultiChild) call(t *testing.T, m splitMultiIPC, op string) splitMultiIPC {
	t.Helper()
	if err := json.NewEncoder(c.in).Encode(m); err != nil {
		t.Fatal("worker pipe failed", err)
	}
	return c.read(t, op)
}
func (c *splitMultiChild) stop(t *testing.T) {
	t.Helper()
	c.call(t, splitMultiIPCOp("exit"), "bye")
	_ = c.in.Close()
	err := c.cmd.Wait()
	c.done = true
	c.cancel()
	if err != nil {
		t.Fatal("worker cleanup failed", err)
	}
}

func TestSplitMultiWorkerBinary(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	name := "nbsr-multi-worker"
	if filepath.Ext(binary) == ".exe" {
		name += ".exe"
	}
	copyPath := filepath.Join(t.TempDir(), name)
	if err = os.WriteFile(copyPath, data, 0700); err != nil {
		t.Fatal(err)
	}
	for _, target := range []int{0, 1} {
		t.Run([]string{"revoke-first", "revoke-second"}[target], func(t *testing.T) {
			admin := splitMultiStartChild(t, copyPath, "admin")
			ready := admin.read(t, "ready")
			if ready.Instance == "" || ready.Endpoint == "" {
				t.Fatal("shared gateway not identified")
			}
			workers := []*splitMultiChild{splitMultiStartChild(t, copyPath, "client"), splitMultiStartChild(t, copyPath, "client")}
			labels := make([]string, 2)
			pairs := make([]splitMultiIPC, 2)
			caps := []string{splitMultiCapability("B"), splitMultiCapability("C")}
			for i, w := range workers {
				w.call(t, ready, "client_ready")
				w.call(t, splitMultiIPCOp("probe"), "denied")
				pairs[i] = w.call(t, splitMultiIPCOp("pair"), "pair")
				m := splitMultiIPCOp("submit")
				m.Pair = pairs[i].Pair
				m.Capability = caps[i]
				labels[i] = admin.call(t, m, "pending").Device
			}
			if labels[0] == labels[1] || len(admin.call(t, splitMultiIPCOp("pending"), "clients").Clients) != 2 {
				t.Fatal("two independent pending identities not established")
			}
			for i, w := range workers {
				m := splitMultiIPCOp("approve")
				m.Device = labels[i]
				m.Code = pairs[i].Code
				admin.call(t, m, "enrolled_no_access")
				w.call(t, splitMultiIPCOp("probe"), "denied")
				m = splitMultiIPCOp("grant")
				m.Device = labels[i]
				m.Service = serviceName
				r := admin.call(t, m, "grant_applied")
				if len(r.Grant) != 0 {
					t.Fatal("operator grant leaked")
				}
				m = splitMultiIPCOp("take")
				m.Device = labels[i]
				m.Capability = caps[i]
				grant := admin.call(t, m, "grant")
				w.call(t, grant, "grant_loaded")
			}
			ids := []string{"00000000000000000000000000000001", "00000000000000000000000000000002"}
			proof := make([]string, 2)
			for i, w := range workers {
				m := splitMultiIPCOp("hold")
				m.RequestID = ids[i]
				r := w.call(t, m, "held")
				proof[i] = r.StreamProof
				if len(proof[i]) != 64 {
					t.Fatal("missing logical stream proof")
				}
			}
			if proof[0] == proof[1] {
				t.Fatal("independent streams not demonstrated")
			}
			m := splitMultiIPCOp("revoke")
			m.Device = labels[target]
			rev := admin.call(t, m, "revoked")
			if rev.Revision != 4 {
				t.Fatal("applied revision missing")
			}
			workers[target].call(t, splitMultiIPCOp("reset"), "reset_confirmed")
			workers[target].call(t, splitMultiIPCOp("probe"), "denied")
			sibling := 1 - target
			m = splitMultiIPCOp("fetch")
			m.RequestID = "f0000000000000000000000000000003"
			page := workers[sibling].call(t, m, "page")
			if page.Digest != ready.PageDigest {
				t.Fatal("fresh sibling request failed")
			}
			m = splitMultiIPCOp("pulse")
			m.RequestID = ids[sibling]
			pulse := admin.call(t, m, "pulsed")
			if pulse.Instance != ready.Instance || pulse.Revision != rev.Revision {
				t.Fatal("gateway identity changed")
			}
			// A human operator can take several seconds to switch to the surviving GUI.
			time.Sleep(4 * time.Second)
			progress := workers[sibling].call(t, splitMultiIPCOp("progress"), "progress")
			if progress.StreamProof != proof[sibling] || progress.Digest != pulse.Digest {
				t.Fatal("original sibling stream not preserved")
			}
			if _, err := hex.DecodeString(pulse.Digest); err != nil || len(pulse.Digest) != 64 {
				t.Fatal("missing fresh payload digest")
			}
			receipts := admin.call(t, splitMultiIPCOp("receipts"), "receipts")
			if receipts.Receipts != 3 || len(receipts.Audit) != 3 {
				t.Fatal("origin receipt correlation failed")
			}
			for _, w := range workers {
				w.stop(t)
			}
			admin.stop(t)
			t.Logf("worker_sha256=%x revision=4 remote_reset=true original_sibling_stream=true origin_receipts=3 cleanup=true", sha256.Sum256(data))
		})
	}
}

func TestSplitMultiWorkerPlacement(t *testing.T) {
	cases := []struct {
		name     string
		env      map[string]string
		ok       bool
		loopback bool
	}{
		{"loopback", map[string]string{"NBSR_MULTI_LAB_LOOPBACK": "1"}, true, true},
		{"private", map[string]string{"NBSR_MULTI_LAB_PRIVATE": "1", "S11_HOME_LISTEN": "192.168.10.2:44444", "S11_HOME_DIAL": "10.0.0.12:44444", "NBSR_MULTI_LAB_CAPACITY": "6", "NBSR_MULTI_LAB_PENDING": "3"}, true, false},
		{"no-mode", map[string]string{}, false, false},
		{"conflicting", map[string]string{"NBSR_MULTI_LAB_PRIVATE": "1", "NBSR_MULTI_LAB_LOOPBACK": "1"}, false, false},
		{"public", map[string]string{"NBSR_MULTI_LAB_PRIVATE": "1", "S11_HOME_LISTEN": "0.0.0.0:44333", "S11_HOME_DIAL": "10.0.0.12:44333"}, false, false},
		{"loopback-with-private", map[string]string{"NBSR_MULTI_LAB_LOOPBACK": "1", "S11_HOME_LISTEN": "192.168.10.2:44444"}, false, false},
		{"mismatched-port", map[string]string{"NBSR_MULTI_LAB_PRIVATE": "1", "S11_HOME_LISTEN": "192.168.10.2:44444", "S11_HOME_DIAL": "10.0.0.12:44443"}, false, false},
		{"capacity-invalid", map[string]string{"NBSR_MULTI_LAB_LOOPBACK": "1", "NBSR_MULTI_LAB_CAPACITY": "17"}, false, false},
		{"pending-invalid", map[string]string{"NBSR_MULTI_LAB_LOOPBACK": "1", "NBSR_MULTI_LAB_CAPACITY": "3", "NBSR_MULTI_LAB_PENDING": "4"}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, e := splitMultiWorkerPlacement(func(k string) string { return tc.env[k] })
			if (e == nil) != tc.ok {
				t.Fatal("placement validation mismatch", e)
			}
			if tc.ok && p.loopback != tc.loopback {
				t.Fatal("placement mode mismatch")
			}
			if tc.name == "private" && (p.capacity != 6 || p.pending != 3 || p.bind != "192.168.10.2:44444" || p.dial != "10.0.0.12:44444") {
				t.Fatal("private placement changed")
			}
		})
	}
}
