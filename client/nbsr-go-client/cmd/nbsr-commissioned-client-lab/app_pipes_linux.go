//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package main

import (
	"context"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"os"
	"syscall"
)

// Set private inherited pipe descriptors nonblocking before wrapping them,
// as the existing source/gateway workers do. Blocking inherited fds cannot
// enforce os.File deadlines; fail before any grant transfer on invalid fds.
func openHeldAppPipes(fds [4]int) ([4]*os.File, error) {
	var pipes [4]*os.File
	seen := map[[2]uint64]bool{}
	for _, fd := range fds {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
			return pipes, authority.ErrInvalidAuthority
		}
		id := [2]uint64{uint64(st.Dev), st.Ino}
		if seen[id] {
			return pipes, authority.ErrInvalidAuthority
		}
		seen[id] = true
	}
	for i, fd := range fds {
		if e := syscall.SetNonblock(fd, true); e != nil {
			for _, p := range pipes {
				if p != nil {
					p.Close()
				}
			}
			return [4]*os.File{}, e
		}
		pipes[i] = os.NewFile(uintptr(fd), "held-app-private-pipe")
		if pipes[i] == nil {
			for _, p := range pipes {
				if p != nil {
					p.Close()
				}
			}
			return [4]*os.File{}, authority.ErrInvalidAuthority
		}
	}
	return pipes, nil
}
func runHeldApplication(root, profile string) error {
	pipes, e := openHeldAppPipes([4]int{0, 1, 3, 4})
	if e != nil {
		return e
	}
	defer func() {
		for _, p := range pipes {
			p.Close()
		}
	}()
	return authority.RunHeldClientApplicationLab(context.Background(), root, profile, pipes[0], pipes[1], pipes[2], pipes[3])
}
