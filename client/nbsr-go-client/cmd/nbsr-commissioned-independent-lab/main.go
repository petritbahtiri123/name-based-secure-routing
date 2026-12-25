//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package main

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"os"
)

func main() {
	root, e := os.Getwd()
	if e == nil && len(os.Args) == 3 && os.Args[2] == "retention-independent-lab-v1" {
		var a, b unix.Stat_t
		e = authority.ErrInvalidAuthority
		if os.Args[1] == "provision" && unix.Fstat(1, &b) == nil && b.Mode&unix.S_IFMT == unix.S_IFIFO && unix.SetNonblock(1, true) == nil {
			e = authority.ProvisionRetentionIndependentLab(root, os.NewFile(1, "private-public-pins"))
		} else if os.Args[1] == "serve" && unix.Fstat(0, &a) == nil && unix.Fstat(1, &b) == nil && a.Mode&unix.S_IFMT == unix.S_IFIFO && b.Mode&unix.S_IFMT == unix.S_IFIFO && (a.Dev != b.Dev || a.Ino != b.Ino) && unix.SetNonblock(0, true) == nil && unix.SetNonblock(1, true) == nil {
			e = authority.RunRetentionIndependentLab(context.Background(), root, os.Args[2], os.NewFile(0, "private-in"), os.NewFile(1, "private-out"))
		}
	} else {
		e = authority.ErrInvalidAuthority
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "independent retention lab rejected")
		os.Exit(1)
	}
}
