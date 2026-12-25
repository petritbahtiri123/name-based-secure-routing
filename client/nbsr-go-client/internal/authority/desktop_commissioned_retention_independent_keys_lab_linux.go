//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

type retentionIndependentPins struct{ Anchor, Clock [32]byte }

// Only the two named protected keys are provisioned in the independent role.
func ProvisionRetentionIndependentLab(root string, out *os.File) error {
	if !commissionedFreshRoot(root, "") || !commissionedPipe(out) {
		return ErrStoragePathRejected
	}
	dir := filepath.Join(root, "keys")
	if e := CreateLocalOperatorDirectory(dir); e != nil {
		return e
	}
	a, e := NewDesktopLabProtectedKey(filepath.Join(dir, "retention-anchor.key"))
	if e != nil {
		return e
	}
	c, e := NewDesktopLabProtectedKey(filepath.Join(dir, "retention-clock.key"))
	if e != nil {
		return e
	}
	if a == ([32]byte{}) || c == ([32]byte{}) || a == c {
		return ErrBindingMismatch
	}
	return writeRetentionIndependentFrame(out, retentionIndependentPins{a, c})
}

func provisionIndependentPinnedRole(ctx context.Context, w commissionedPinnedWorker, root string) (retentionIndependentPins, error) {
	var zero retentionIndependentPins
	if ctx == nil || ctx.Err() != nil || !commissionedFreshRoot(root, "") {
		return zero, ErrStoragePathRejected
	}
	bin, e := openCommissionedPinnedWorker(w, "independent")
	if e != nil {
		return zero, e
	}
	defer bin.Close()
	r, out, e := os.Pipe()
	if e != nil {
		return zero, e
	}
	defer commissionedCloseFiles(r, out)
	bounded, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, "/proc/self/fd/3", "provision", retentionIndependentProfile)
	cmd.Dir = root
	cmd.Env = []string{}
	cmd.Stdout = out
	cmd.ExtraFiles = []*os.File{bin}
	if e = cmd.Start(); e != nil {
		return zero, e
	}
	out.Close()
	stop := context.AfterFunc(bounded, func() { r.Close() })
	defer stop()
	if deadline, ok := bounded.Deadline(); ok {
		if e = r.SetReadDeadline(deadline); e != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return zero, e
		}
	}
	reader := bufio.NewReaderSize(r, retentionIndependentMaxFrame)
	var pins retentionIndependentPins
	if e = readCommissionedGatewayValue(reader, &pins, retentionIndependentMaxFrame); e != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return zero, e
	}
	if e = cmd.Wait(); e != nil {
		return zero, e
	}
	if _, e = reader.ReadByte(); e != io.EOF || pins.Anchor == ([32]byte{}) || pins.Clock == ([32]byte{}) || pins.Anchor == pins.Clock {
		return zero, ErrBindingMismatch
	}
	return pins, nil
}

func provisionCommissionedIndependentSourceKeys(dir string) (commissionedSourcePins, error) {
	var pins commissionedSourcePins
	if !commissionedFreshRoot(dir, "") {
		return pins, ErrStoragePathRejected
	}
	for i, name := range commissionedSourceKeyNames {
		if i == 2 || i == 3 {
			continue
		}
		p, e := NewDesktopLabProtectedKey(filepath.Join(dir, name))
		if e != nil {
			return commissionedSourcePins{}, e
		}
		pins[i] = p
	}
	return pins, nil
}
func openCommissionedIndependentSourceKeys(dir string, pins commissionedSourcePins) ([7]ed25519.PrivateKey, error) {
	var keys [7]ed25519.PrivateKey
	if commissionedPrivateDirectory(dir) != nil {
		return keys, ErrStoragePathRejected
	}
	seen := map[[32]byte]bool{}
	for _, pin := range pins {
		if pin == ([32]byte{}) || seen[pin] {
			return keys, ErrBindingMismatch
		}
		seen[pin] = true
	}
	for _, name := range []string{commissionedSourceKeyNames[2], commissionedSourceKeyNames[3]} {
		if _, e := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(e) {
			return keys, ErrStoragePathRejected
		}
	}
	for i, name := range commissionedSourceKeyNames {
		if i == 2 || i == 3 {
			continue
		}
		k, e := OpenDesktopLabProtectedKey(filepath.Join(dir, name), pins[i])
		if e != nil {
			for _, v := range keys {
				clear(v)
			}
			return [7]ed25519.PrivateKey{}, e
		}
		keys[i] = k
	}
	return keys, nil
}

func commissionedIndependentRetentionConfig(route AcquireRequest, pins commissionedSourcePins) (retentionAnchorConfig, error) {
	var zero retentionAnchorConfig
	if route.Device != (identity.DeviceIdentity{}) || route.Key.DeviceID != ([32]byte{}) || route.Key.DeviceGeneration != 0 {
		return zero, ErrBindingMismatch
	}
	seen := map[[32]byte]bool{}
	for _, pin := range pins {
		if pin == ([32]byte{}) || seen[pin] {
			return zero, ErrBindingMismatch
		}
		seen[pin] = true
	}
	raw, e := json.Marshal(route)
	if e != nil || len(raw) > desktopPolicyMaxBytes {
		return zero, ErrInvalidAuthority
	}
	c := retentionAnchorConfig{Scope: desktopMultiPolicyScope(sha256.Sum256(raw)), SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, SourcePin: pins[0], AnchorPin: pins[2], ClockPin: pins[3]}
	if !validRetentionConfig(c) {
		return zero, ErrBindingMismatch
	}
	return c, nil
}
