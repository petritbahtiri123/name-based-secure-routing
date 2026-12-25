//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

// Explicit lab binary: trusted same-user launcher, private inherited pipes.
// No ambient role, default operation, network enrollment or production mode.
package main

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
)

func main() {
	root, e := os.Getwd()
	if e == nil && len(os.Args) >= 3 && os.Args[2] == wirepeer.RoadmapAuthorityV3CommissionedProfileName {
		switch {
		case len(os.Args) == 3 && os.Args[1] == "provision":
			e = authority.ProvisionCommissionedSourceLab(root, os.Stdout)
		case len(os.Args) == 3 && os.Args[1] == "provision-independent":
			e = authority.ProvisionCommissionedIndependentSourceLab(root, os.Stdout)
		case len(os.Args) == 3 && os.Args[1] == "recover-independent":
			e = authority.ErrInvalidAuthority
			fds := []int{0, 1, 3, 4}
			seen := map[[2]uint64]bool{}
			ok := true
			for _, fd := range fds {
				var st unix.Stat_t
				if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
					ok = false
					break
				}
				key := [2]uint64{uint64(st.Dev), st.Ino}
				if seen[key] || unix.SetNonblock(fd, true) != nil {
					ok = false
					break
				}
				seen[key] = true
			}
			if ok {
				e = authority.RunCommissionedColdSourceRecoveryLab(context.Background(), root, os.Args[2], os.NewFile(0, "private-in"), os.NewFile(1, "private-out"), os.NewFile(3, "retention-in"), os.NewFile(4, "retention-out"))
			}
		case len(os.Args) == 3 && os.Args[1] == "serve-live-independent":
			e = authority.ErrInvalidAuthority
			fds := []int{0, 1, 3, 4, 5, 6}
			seen := map[[2]uint64]bool{}
			valid := true
			for _, fd := range fds {
				var st unix.Stat_t
				if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
					valid = false
					break
				}
				key := [2]uint64{uint64(st.Dev), st.Ino}
				if seen[key] || unix.SetNonblock(fd, true) != nil {
					valid = false
					break
				}
				seen[key] = true
			}
			if valid {
				e = authority.RunCommissionedIndependentLiveSourceLab(context.Background(), root, os.Args[2], os.NewFile(0, "private-admin-in"), os.NewFile(1, "private-admin-out"), os.NewFile(3, "gateway-in"), os.NewFile(4, "gateway-out"), os.NewFile(5, "retention-in"), os.NewFile(6, "retention-out"))
			}
		case len(os.Args) == 3 && os.Args[1] == "serve-live":
			in, out := os.NewFile(3, "gateway-in"), os.NewFile(4, "gateway-out")
			var a, b unix.Stat_t
			e = authority.ErrInvalidAuthority
			if unix.Fstat(0, &a) == nil && unix.Fstat(1, &b) == nil && a.Mode&unix.S_IFMT == unix.S_IFIFO && b.Mode&unix.S_IFMT == unix.S_IFIFO && (a.Dev != b.Dev || a.Ino != b.Ino) && unix.SetNonblock(0, true) == nil && unix.SetNonblock(1, true) == nil {
				e = authority.RunCommissionedLiveSourceLab(context.Background(), root, os.Args[2], os.NewFile(0, "private-admin-in"), os.NewFile(1, "private-admin-out"), in, out)
			}
		case len(os.Args) == 4 && os.Args[1] == "serve":
			in, out := os.NewFile(3, "gateway-in"), os.NewFile(4, "gateway-out")
			e = authority.RunCommissionedSourceLab(context.Background(), root, os.Args[2], os.Args[3], os.Stdin, os.Stdout, in, out)
		default:
			e = authority.ErrInvalidAuthority
		}
	} else {
		e = authority.ErrInvalidAuthority
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "commissioned source lab rejected")
		os.Exit(1)
	}
}
