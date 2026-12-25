//go:build (linux || windows) && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package main

import (
	"context"
	"fmt"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"os"
)

func main() {
	root, e := os.Getwd()
	if e == nil && len(os.Args) == 3 && os.Args[1] == "client" && os.Args[2] == authority.HeldClientLabProfile {
		e = authority.RunHeldClientLab(context.Background(), root, os.Args[2], os.Stdin, os.Stdout)
	} else if e == nil && len(os.Args) == 3 && os.Args[1] == "client-app" && os.Args[2] == authority.HeldClientLabProfile {
		e = runHeldApplication(root, os.Args[2])
	} else {
		e = authority.ErrInvalidAuthority
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, "held client lab rejected")
		os.Exit(1)
	}
}
