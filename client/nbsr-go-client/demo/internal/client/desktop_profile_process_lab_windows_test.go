//go:build windows && roadmap_fixture

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Only public commissioning, enrolled identity and redacted correlation
// values cross process boundaries. Pairing codes stay inside the first child.
type desktopProcessEvidence struct {
	Directory     string
	Commissioning *fixture.DesktopLabCommissioning
	ProofPin      [32]byte
	Device        identity.DeviceIdentity
	GrantDigest   authority.RouteGrantDigest
	FirstRequest  authority.RequestID
	PID           int
	Denied        bool
}

func desktopActualProcessWorker(t *testing.T) {
	var input desktopProcessEvidence
	if json.NewDecoder(io.LimitReader(os.Stdin, 64<<10)).Decode(&input) != nil {
		t.Fatal("invalid child input")
	}
	if input.Commissioning == nil {
		session, err := NewDesktopControlSession(input.Directory)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		receipt, err := session.Pair(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err = session.Operator([]string{"approve", "C", receipt.Code, receipt.Fingerprint}); err != nil {
			t.Fatal(err)
		}
		if got, err := session.Check(t.Context()); err != nil || got != "policy_denied" {
			t.Fatal(got, err)
		}
		if _, err = session.Operator([]string{"grant", "C", "nbsr-demo-service-a-v1"}); err != nil {
			t.Fatal(err)
		}
		if got, err := session.Check(t.Context()); err != nil || got != "grant_verified" {
			t.Fatal(got, err)
		}
		profile, err := session.ProtectedProfile()
		if err != nil {
			t.Fatal(err)
		}
		input.Commissioning = &profile.Source
		input.ProofPin = profile.ProofPin
		input.Device = profile.Device
		input.GrantDigest = session.reservation.RouteGrantDigest()
		input.FirstRequest = session.route.RequestID
		input.PID = os.Getpid()
		session.Close()
	} else {
		trusted := DesktopControlProfile{Source: *input.Commissioning, ProofPin: input.ProofPin, Device: input.Device}
		session, err := OpenDesktopControlSession(t.Context(), input.Directory, trusted)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		if session.server.Endpoint != "https://"+input.Commissioning.Endpoint || session.server.Commissioning.Pins != input.Commissioning.Pins || !bytes.Equal(session.server.Commissioning.Certificate, input.Commissioning.Certificate) || session.route.Device != input.Device || session.proof.public != input.ProofPin {
			t.Fatal("source or client trust changed")
		}
		if _, err = session.Pair(t.Context()); err == nil {
			t.Fatal("reopen allowed reenrollment")
		}
		if got, err := session.Check(t.Context()); err != nil || got != "policy_denied" || session.reservation != nil {
			t.Fatal("new grant not signed denied", got, err)
		}
		status, err := session.Operator([]string{"status"})
		if err != nil || status != "C gateway revocation pending; new grants denied." {
			t.Fatal("missing pending state", status, err)
		}
		// The verified policy store is opened before bind. Correlate its
		// nonsecret digest to the exact original signed grant without logging it.
		file, err := os.Open(filepath.Join(input.Directory, "desktop-source", "state", "desktop-policy.json"))
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			Phase       string
			GrantDigest [32]byte
		}
		err = json.NewDecoder(io.LimitReader(file, 16<<10)).Decode(&state)
		_ = file.Close()
		if err != nil || state.Phase != "revocation-pending" || state.GrantDigest != [32]byte(input.GrantDigest) {
			t.Fatal("old digest not retained")
		}
		input.Denied = true
		input.PID = os.Getpid()
		session.Close()
	}
	if json.NewEncoder(os.Stdout).Encode(input) != nil {
		t.Fatal("proof IPC failed")
	}
}

func TestActualDesktopControlProfileOSRestart(t *testing.T) {
	if os.Args[len(os.Args)-1] == "desktop-actual-process-worker" {
		desktopActualProcessWorker(t)
		return
	}
	run := func(in desktopProcessEvidence) desktopProcessEvidence {
		t.Helper()
		data, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "desktop-actual-process-worker")
		cmd.Stdin = bytes.NewReader(data)
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("desktop OS process failed: %v: %s", err, raw)
		}
		var out desktopProcessEvidence
		if json.NewDecoder(bytes.NewReader(raw)).Decode(&out) != nil {
			t.Fatal("desktop process evidence invalid")
		}
		return out
	}
	root := testfixture.TempDir(t)
	first := run(desktopProcessEvidence{Directory: root})
	if first.PID == 0 || first.PID == os.Getpid() || first.Commissioning == nil || first.Device.ID == ([32]byte{}) || first.GrantDigest == (authority.RouteGrantDigest{}) || sha256.Sum256(first.ProofPin[:]) != [32]byte(first.Commissioning.Route.Key.ProofThumbprint) {
		t.Fatal("invalid initial process")
	}
	second := run(first)
	if !second.Denied || second.PID == first.PID || second.Device != first.Device || second.ProofPin != first.ProofPin || second.GrantDigest != first.GrantDigest || second.Commissioning.Endpoint != first.Commissioning.Endpoint || second.Commissioning.Pins != first.Commissioning.Pins {
		t.Fatal("process restart did not preserve trust")
	}
	t.Log("actual source/control startup and fresh OS process reopen: same device, proof pin, source endpoint/cert/issuers, new grant denied, old digest pending; no active gateway claim")
}
