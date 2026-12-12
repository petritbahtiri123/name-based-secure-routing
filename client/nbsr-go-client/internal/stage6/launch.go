// Package stage6 gates the two development fixture processes.
package stage6

import (
	"fmt"
	"os"
	"slices"
)

func allowed(role string, args []string, scope, pair string) bool {
	if (scope != "local" && scope != "vm") || scope != pair {
		return false
	}
	want := []string{"--profile", "development", "--scope", scope}
	switch role {
	case "client":
		want = append(want, "--enroll-initial")
	case "operator":
	default:
		return false
	}
	return slices.Equal(args, want)
}

func Main(role string) {
	scope := os.Getenv("NBSR_STAGE6_PAIR")
	if allowed(role, os.Args[1:], scope, os.Getenv("NBSR_STAGE5_PAIR")) {
		launch(role, scope)
	}
	fmt.Fprintln(os.Stderr, "Stage 6 development fixture refused")
	os.Exit(2)
}
