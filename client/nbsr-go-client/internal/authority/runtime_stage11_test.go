//go:build connector_development && stage6_quic && stage11_quic

package authority_test

import (
	"context"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

var stage11Containers string // Opt in only in the separate Linux test build.

func init() {
	stage11Isolated = stage11Containers == "isolated"
	stage11Ingress = func(t *testing.T, ctx context.Context) (io.ReadWriter, func() error) {
		now, err := strconv.ParseUint(os.Getenv("NBSR_STAGE6_CURRENT_EPOCH"), 10, 64)
		wall := uint64(time.Now().Unix())
		if err != nil || now > wall || wall-now >= 24 || os.Getenv("NBSR_STAGE6_LIVE_TEST") == "" {
			t.Fatal("invalid Stage 11 epoch or profile")
		}
		if stage11Containers == "isolated" {
			p, err := wirepeer.OpenContainerIngress(ctx, now, os.Getenv("NBSR_STAGE6_MATRIX") != "allow")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := p.Close(); err != nil {
					t.Error(err)
				}
			})
			return p.Edge, func() error {
				var ack [len("S11_VERIFIED\n")]byte
				if _, err := io.ReadFull(os.Stdin, ack[:]); err != nil || string(ack[:]) != "S11_VERIFIED\n" {
					return io.ErrUnexpectedEOF
				}
				return nil
			}
		}
		p, err := wirepeer.OpenFixtureIngress(ctx, t.TempDir(), now, os.Getenv("NBSR_STAGE6_MATRIX") != "allow")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := p.Close(); err != nil {
				t.Error(err)
			}
		})
		return p.Edge, p.Finish
	}
}
func TestStage11ClientWorker(t *testing.T) {
	if os.Getenv("NBSR_S11_WORKLOAD") != "fixture" {
		t.Skip("subprocess only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if err := wirepeer.RunFixtureWorkload(ctx, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
