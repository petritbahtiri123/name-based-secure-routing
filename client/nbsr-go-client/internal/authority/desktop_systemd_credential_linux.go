//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func desktopSystemdCredential(purpose string, encrypt bool, raw []byte) ([]byte, error) {
	args, err := desktopSystemdCredentialArgs(purpose, encrypt, raw)
	if err != nil {
		return nil, err
	}
	const executable = "/usr/bin/systemd-creds"
	// Never resolve a helper via the user's PATH or accept writable executable ancestry.
	for _, path := range []string{"/", "/usr", "/usr/bin", executable} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm()&0022 != 0 {
			return nil, ErrStorageUnsupported
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || (path == executable && !info.Mode().IsRegular()) || (path != executable && !info.IsDir()) {
			return nil, ErrStorageUnsupported
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "SYSTEMD_LOG_LEVEL=err"}
	cmd.Stdout, cmd.Stderr, cmd.Stdin = new(desktopSystemdCredentialOutput), io.Discard, bytes.NewReader(raw)
	cmd.WaitDelay = time.Second
	out := cmd.Stdout.(*desktopSystemdCredentialOutput)
	defer func() { clear(out.Bytes()) }()
	if err := cmd.Run(); err != nil || ctx.Err() != nil || out.Len() == 0 {
		return nil, ErrStorageUnsupported
	}
	return bytes.Clone(out.Bytes()), nil
}
