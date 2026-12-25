//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const protectedReceiptWorkerEnv = "NBSR_SYNTHETIC_RECEIPT_KEY_CHILD"

type protectedReceiptWorkerInput struct {
	Path string
	Pin  [32]byte
}

func TestACPProtectedReceiptKeySubprocessWorker(t *testing.T) {
	if os.Getenv(protectedReceiptWorkerEnv) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 4097))
	var input protectedReceiptWorkerInput
	if e != nil || len(raw) > 4096 || json.Unmarshal(raw, &input) != nil {
		t.Fatal("invalid worker input")
	}
	key, e := OpenDesktopLabProtectedKey(input.Path, input.Pin)
	if e != nil {
		fmt.Println("NBSR_KEY_DENIED")
		return
	}
	defer clear(key)
	challenge := []byte("synthetic gateway receipt reopen proof")
	if !ed25519.Verify(input.Pin[:], challenge, ed25519.Sign(key, challenge)) {
		t.Fatal("protected signer mismatch")
	}
	fmt.Println("NBSR_KEY_VERIFIED")
}
func init() {
	configureRoadmapProtectedReceipt = func(t *testing.T, ctx context.Context, root string, hooks *wirepeer.RoadmapACPRenewalHooks) error {
		t.Helper()
		dir := filepath.Join(root, "gateway-receipt-keys")
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
		path := filepath.Join(dir, "gateway-receipt.key")
		pin, err := NewDesktopLabProtectedKey(path)
		if err != nil {
			return err
		}
		if _, e := NewDesktopLabProtectedKey(path); e == nil {
			return ErrInvalidAuthority
		}
		executable, e := os.Executable()
		if e != nil {
			return e
		}
		reopen := func(ctx context.Context, path string, p [32]byte, verdict string) error {
			raw, e := json.Marshal(protectedReceiptWorkerInput{Path: path, Pin: p})
			if e != nil {
				return e
			}
			cmd := exec.CommandContext(ctx, executable, "-test.run=^TestACPProtectedReceiptKeySubprocessWorker$", "-test.count=1")
			cmd.Env = append(os.Environ(), protectedReceiptWorkerEnv+"=1", "GORACE=atexit_sleep_ms=0")
			cmd.Stdin = bytes.NewReader(raw)
			out, e := cmd.CombinedOutput()
			if e != nil || !bytes.Contains(out, []byte(verdict+"\n")) {
				return ErrBindingMismatch
			}
			return nil
		}
		if e = reopen(ctx, path, pin, "NBSR_KEY_VERIFIED"); e != nil {
			return e
		}
		wrong := pin
		wrong[0] ^= 1
		if e = reopen(ctx, path, wrong, "NBSR_KEY_DENIED"); e != nil {
			return e
		}
		if e = reopen(ctx, filepath.Join(dir, "anchor.key"), pin, "NBSR_KEY_DENIED"); e != nil {
			return e
		}
		protected, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		defer clear(protected)
		wrongRole := filepath.Join(dir, "route.key")
		if e = writeEnrollmentStateIntegrityBlobAtomically(wrongRole, protected); e != nil {
			return e
		}
		if e = reopen(ctx, wrongRole, pin, "NBSR_KEY_DENIED"); e != nil {
			return e
		}
		// A new OS-protected signer instance is opened for the actual gateway.
		// The source verifier retains only the separately provisioned public pin.
		hooks.ReceiptSignerPin = pin
		check, e := OpenDesktopLabProtectedKey(path, pin)
		if e != nil {
			return e
		}
		seed := check.Seed()
		contains := bytes.Contains(protected, seed)
		clear(seed)
		clear(check)
		if contains {
			return ErrInvalidAuthority
		}
		hooks.OpenReceiptSigner = func() (ed25519.PrivateKey, error) { return OpenDesktopLabProtectedKey(path, pin) }
		verify := hooks.VerifyRecovery
		hooks.VerifyRecovery = func(ctx context.Context, r wirepeer.RoadmapACPRecoveryContext) error {
			if r.Pin != pin || verify == nil {
				return ErrBindingMismatch
			}
			if e := verify(ctx, r); e != nil {
				return e
			}
			// A separate process can still reopen the same protected signer
			// after the gateway produced the signed withdrawal.
			return reopen(ctx, path, pin, "NBSR_KEY_VERIFIED")
		}
		return nil
	}
}
