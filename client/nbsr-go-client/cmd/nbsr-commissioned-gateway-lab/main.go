//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package main

import (
	"context"
	"fmt"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"syscall"
)

func main() {
	root, e := os.Getwd()
	if e == nil && len(os.Args) == 3 && os.Args[2] == wirepeer.RoadmapAuthorityV3CommissionedProfileName {
		switch os.Args[1] {
		case "provision":
			e = authority.ProvisionCommissionedGatewayLab(root, os.Stdout)
		case "serve":
			// Inherited descriptors are normally blocking. Make only these
			// explicitly private pipes pollable before creating Go wrappers;
			// otherwise os.File deadlines do not bound a source exchange.
			var pipes [4]*os.File
			for i, fd := range []int{0, 1, 3, 4} {
				var st syscall.Stat_t
				if e = syscall.Fstat(fd, &st); e != nil || st.Mode&syscall.S_IFMT != syscall.S_IFIFO {
					e = authority.ErrInvalidAuthority
					break
				}
				if e = syscall.SetNonblock(fd, true); e != nil {
					break
				}
				pipes[i] = os.NewFile(uintptr(fd), "commissioned-private-pipe")
				if pipes[i] == nil {
					e = authority.ErrInvalidAuthority
					break
				}
			}
			if e == nil {
				e = authority.RunCommissionedGatewayLab(context.Background(), root, os.Args[2], pipes[0], pipes[1], pipes[2], pipes[3])
			}
		default:
			e = authority.ErrInvalidAuthority
		}
	} else {
		e = authority.ErrInvalidAuthority
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "commissioned gateway lab rejected:", e)
		os.Exit(1)
	}
}
