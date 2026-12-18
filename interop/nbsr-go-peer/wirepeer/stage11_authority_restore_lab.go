//go:build roadmap_join && connector_development && stage6_quic && stage11_quic && roadmap_restart_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

const restartAuthoritySnapshotDomain = "NBSR-RESTART-AUTHORITY-SNAPSHOT-LAB-v1\x00"

type restartAuthorityInput struct {
	Snapshot restartLabView
	Signer   ed25519.PrivateKey // Per-run synthetic key, via stdin only.
	Nonce    [32]byte
}

type restartAuthorityOutput struct {
	PID  int
	View restartLabView
}

func restartAuthoritySnapshotBytes(snapshot restartLabView) []byte {
	return append([]byte(restartAuthoritySnapshotDomain), snapshot.signingBytes()...)
}

func persistRestartAuthority(t *testing.T, path string, source *restartLabAuthority) string {
	t.Helper()
	state := restartLabView{
		Grants: source.grants, Revision: source.revision, RevokedA: source.revokedA, Origin: source.origin,
		EnrolledProfile: source.enrolledProfile,
	}
	state.Signature = ed25519.Sign(source.signer, restartAuthoritySnapshotBytes(state))
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal("encode lab authority snapshot")
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal("write test-owned authority snapshot", err)
	}
	return path
}

func restartLabChild(ctx context.Context, exe, role string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestStage11RestartLabWorker$", "-test.timeout=11s")
	for _, k := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.Env = append(cmd.Env, restartWorkerEnv+"="+role)
	return cmd
}

func restartAuthorityWorker(t *testing.T) {
	in := json.NewDecoder(io.LimitReader(os.Stdin, 4096))
	in.DisallowUnknownFields()
	var req restartAuthorityInput
	if err := in.Decode(&req); err != nil || len(req.Signer) != ed25519.PrivateKeySize || req.Nonce == ([32]byte{}) {
		t.Fatal("invalid lab authority startup input")
	}
	s := req.Snapshot
	if s.Challenge != ([32]byte{}) || s.ValidUntil != 0 || s.Revision == 0 || !s.Origin.IsValid() || s.Grants[0] == s.Grants[1] ||
		!ed25519.Verify(req.Signer.Public().(ed25519.PublicKey), restartAuthoritySnapshotBytes(s), s.Signature) {
		t.Fatal("unverified lab authority snapshot")
	}
	a := restartLabAuthority{signer: req.Signer, grants: s.Grants, revision: s.Revision,
		revokedA: s.RevokedA, origin: s.Origin, enrolledProfile: s.EnrolledProfile}
	if err := json.NewEncoder(os.Stdout).Encode(restartAuthorityOutput{
		PID: os.Getpid(), View: a.view(req.Nonce, uint64(time.Now().Unix())),
	}); err != nil {
		t.Fatal("failed to return lab view")
	}
}

func restoreRestartAuthority(t *testing.T, path string, signer ed25519.PrivateKey, pid *int) func([32]byte, uint64) restartLabView {
	t.Helper()
	return func(nonce [32]byte, _ uint64) restartLabView {
		state, err := os.ReadFile(path) // Exact snapshot path in the caller's test-owned directory.
		if err != nil || len(state) > 2048 {
			t.Fatal("lab authority snapshot unavailable")
		}
		var snapshot restartLabView
		if err := json.Unmarshal(state, &snapshot); err != nil {
			t.Fatal("invalid lab authority snapshot")
		}
		input, err := json.Marshal(restartAuthorityInput{Snapshot: snapshot, Signer: signer, Nonce: nonce})
		if err != nil {
			t.Fatal("encode lab authority worker request")
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := restartLabChild(ctx, exe, "authority")
		cmd.Stdin = bytes.NewReader(input)
		output, err := cmd.Output()
		if err != nil {
			t.Fatal("lab authority worker did not exit cleanly", err)
		}
		var result restartAuthorityOutput
		if err := json.NewDecoder(bytes.NewReader(output)).Decode(&result); err != nil ||
			result.PID != cmd.Process.Pid || result.View.Revision != snapshot.Revision {
			t.Fatal("invalid recovered lab authority receipt")
		}
		if pid != nil {
			*pid = result.PID
		}
		return result.View
	}
}
