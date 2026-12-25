//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

const sourceV2RecoveryChild = "NBSR_SYNTHETIC_SOURCE_V2_RECOVERY_CHILD"

type sourceV2RecoveryInput struct {
	Dir        string
	Config     sourceV2ExpectationConfig
	Owner, Pin [32]byte
	Recovery   wirepeer.RoadmapACPWithdrawalV2RecoveryContext
}

func TestACPSourceV2RecoverySubprocessWorker(t *testing.T) {
	if os.Getenv(sourceV2RecoveryChild) != "1" {
		t.Skip("worker only")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	var in sourceV2RecoveryInput
	if e != nil || len(raw) > 16384 || json.Unmarshal(raw, &in) != nil {
		t.Fatal("invalid v2 evidence input")
	}
	record, e := readSourceV2Expectation(in.Dir, in.Config, in.Owner, in.Pin)
	if e != nil || !sourceV2RecoveryMatches(in.Recovery, in.Config) {
		fmt.Println("NBSR_SOURCE_V2_DENIED")
		return
	}
	if _, e = wirepeer.ReadRoadmapACPWithdrawalV2(in.Recovery, record.Body.Applied, in.Config.GatewayPin); e != nil {
		fmt.Println("NBSR_SOURCE_V2_DENIED")
		return
	}
	fmt.Println("NBSR_SOURCE_V2_VERIFIED")
}
func exerciseSourceV2RecoveryProcess(ctx context.Context, dir string, c sourceV2ExpectationConfig, owner, pin [32]byte, recovery wirepeer.RoadmapACPWithdrawalV2RecoveryContext) error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	original := sourceV2RecoveryInput{Dir: dir, Config: c, Owner: owner, Pin: pin, Recovery: recovery}
	try := func(in sourceV2RecoveryInput, expect string) error {
		raw, e := json.Marshal(in)
		if e != nil {
			return e
		}
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestACPSourceV2RecoverySubprocessWorker$", "-test.count=1")
		cmd.Env = append(os.Environ(), sourceV2RecoveryChild+"=1", "GORACE=atexit_sleep_ms=0")
		cmd.Stdin = bytes.NewReader(raw)
		out, e := cmd.CombinedOutput()
		if e != nil || !bytes.Contains(out, []byte(expect+"\n")) {
			return fmt.Errorf("source v2 child: %w", ErrBindingMismatch)
		}
		return nil
	}
	if e = try(original, "NBSR_SOURCE_V2_VERIFIED"); e != nil {
		return e
	}
	for _, wrong := range []sourceV2RecoveryInput{
		func() sourceV2RecoveryInput { v := original; v.Owner[0] ^= 1; return v }(),
		func() sourceV2RecoveryInput { v := original; v.Pin[0] ^= 1; return v }(),
		func() sourceV2RecoveryInput { v := original; v.Config.SourcePin[0] ^= 1; return v }(),
		func() sourceV2RecoveryInput { v := original; v.Config.GatewayPin[0] ^= 1; return v }(),
		func() sourceV2RecoveryInput { v := original; v.Recovery.Anchor.Checkpoint[0] ^= 1; return v }(),
		func() sourceV2RecoveryInput { v := original; v.Recovery.Anchor.Revision--; return v }(),
		func() sourceV2RecoveryInput { v := original; v.Dir = filepath.Join(dir, "absent"); return v }(),
		func() sourceV2RecoveryInput {
			v := original
			v.Recovery.ReceiptDir = filepath.Join(recovery.ReceiptDir, "absent")
			return v
		}(),
	} {
		if e = try(wrong, "NBSR_SOURCE_V2_DENIED"); e != nil {
			return e
		}
	}
	// A separate synthetic owned directory contains tampered bytes; never
	// corrupt the genuine expectation. Even a newly computed hash cannot
	// authorize content with an invalid source signature.
	corruptDir := filepath.Join(filepath.Dir(dir), "v2-corrupt-expectation")
	if e = CreateLocalOperatorDirectory(corruptDir); e != nil {
		return e
	}
	raw, found, e := readEnrollmentStateBlob(sourceV2ExpectationPath(dir, owner))
	if e != nil || !found || len(raw) == 0 {
		return ErrFloorInvalid
	}
	var record sourceV2ExpectationRecord
	if json.Unmarshal(raw, &record) != nil {
		return ErrFloorInvalid
	}
	record.Signature[0] ^= 1
	raw, e = json.Marshal(record)
	if e != nil {
		return e
	}
	if e = writeEnrollmentStateIntegrityBlobAtomically(sourceV2ExpectationPath(corruptDir, owner), raw); e != nil {
		return e
	}
	wrong := original
	wrong.Dir = corruptDir
	wrong.Pin = sha256.Sum256(raw)
	return try(wrong, "NBSR_SOURCE_V2_DENIED")
}
