//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"context"
	"io"
	"os"

	"testing"
	"time"
)

// Test only the two independent first hops. No upstream data or revocation
// is simulated here. A successful precondition cannot certify selective R2.
func TestTwoIngressPrecondition(t *testing.T) {
	// Register before the first TempDir so its cleanup finishes first.
	dirs := make(map[string]string)
	t.Cleanup(func() {
		for label, dir := range dirs {
			if _, err := os.Lstat(dir); !os.IsNotExist(err) {
				t.Errorf("%s fixture directory removal unconfirmed: %v", label, err)
			} else {
				t.Logf("removed=%s fixture_directory", label)
			}
		}
	})
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	var first *FixtureIngress
	for _, label := range []string{"A", "B"} {
		dir := t.TempDir()
		dirs[label] = dir
		pair, err := OpenFixtureIngress(ctx, dir, 1750000100, false)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			// Intentional teardown of the pending GET, never a revocation.
			if err := pair.Close(); err != nil || pair.proc.ProcessState == nil {
				t.Errorf("%s cleanup unconfirmed: %v", label, err)
				return
			}
			t.Logf("cleanup=%s child_reaped listener_closed", label)
		}()
		if err := pair.Edge.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		read := func(want string) {
			t.Helper()
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(pair.Edge, buf); err != nil || string(buf) != want {
				t.Fatal("unexpected ingress request", err)
			}
		}
		read(FixtureConnect)
		if _, err := io.WriteString(pair.Edge, FixtureAccepted); err != nil {
			t.Fatal(err)
		}
		read(FixtureRequest)
		t.Logf("client=%s get_ns=%d pid=%d stream=%d leaf=%x proof=%x grant=%x",
			label, time.Since(start).Nanoseconds(), pair.pid, pair.Edge.StreamID(),
			pair.leafHash, pair.proofHash, pair.grantHash)
		if first == nil {
			first = pair
			continue
		}
		if first.pid == pair.pid || first.leafHash == pair.leafHash ||
			first.proofHash == pair.proofHash || first.grantHash == pair.grantHash {
			t.Fatal("expected independent credentials and processes")
		}
		if ctx.Err() != nil || first.Edge.Context().Err() != nil || pair.Edge.Context().Err() != nil {
			t.Fatal("inactive send side before teardown")
		}
	}
}
