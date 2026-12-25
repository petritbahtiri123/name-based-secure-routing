//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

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
	var e error = authority.ErrInvalidAuthority
	if len(os.Args) == 3 && os.Args[1] == "serve" && os.Args[2] == wirepeer.RoadmapAuthorityV3CommissionedProfileName {
		var a, b unix.Stat_t
		if unix.Fstat(0, &a) == nil && unix.Fstat(1, &b) == nil && a.Mode&unix.S_IFMT == unix.S_IFIFO && b.Mode&unix.S_IFMT == unix.S_IFIFO && (a.Dev != b.Dev || a.Ino != b.Ino) && unix.SetNonblock(0, true) == nil && unix.SetNonblock(1, true) == nil {
			e = authority.RunCommissionedPairLab(context.Background(), os.Args[2], os.NewFile(0, "private-in"), os.NewFile(1, "private-out"))
		}
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "commissioned pair lab rejected")
		os.Exit(1)
	}
}
