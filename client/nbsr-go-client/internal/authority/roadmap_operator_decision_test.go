//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package authority

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapConditionalOperatorRevocation(t *testing.T) {
	operatorCancelled := errors.New("operator did not authorize revocation")
	for _, tc := range []struct {
		name    string
		wantErr error
	}{
		{"approve", nil}, {"cancel", operatorCancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			roadmapEnrollment(t, func(t *testing.T, now uint64, grant []byte, issued [32]byte,
				issuer ed25519.PublicKey, proof ed25519.PrivateKey, control []byte, controlProof ed25519.PrivateKey) {
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				calls := 0
				evidence, err := wirepeer.RoadmapFixtureSelectiveWithOperator(ctx, t.TempDir(), now,
					grant, control, issued, issuer, proof, controlProof, "0",
					func(ctx context.Context, target [32]byte, a, b int32) error {
						calls++
						if ctx.Err() != nil || target != issued || a != 1 || b != 1 {
							t.Fatalf("operator decision presented with unexpected grant or traffic: %d %d", a, b)
						}
						return tc.wantErr
					})
				if calls != 1 || !errors.Is(err, tc.wantErr) {
					t.Fatalf("calls=%d error=%v expected=%v", calls, err, tc.wantErr)
				}
				if tc.wantErr != nil {
					if evidence != (wirepeer.RoadmapSelectiveEvidence{}) {
						t.Fatal("cancelled decision emitted revocation evidence")
					}
				} else if evidence.Target != issued || evidence.Decision == ([16]byte{}) ||
					evidence.ARequests != 1 || evidence.BRequests != 2 {
					t.Fatalf("approved decision did not produce the isolated result: %+v", evidence)
				}
			})
		})
	}
}

// TestRoadmapOperatorTerminalWorker is only the bounded local lab terminal.
// The parent passes a private stdin, not a listener or a remote admin token.
func TestRoadmapOperatorTerminalWorker(t *testing.T) {
	if os.Getenv("NBSR_OPERATOR_TERMINAL_WORKER") != "1" {
		t.Skip("run via the local lab terminal")
	}
	cancelled := errors.New("local lab decision cancelled")
	roadmapEnrollment(t, func(t *testing.T, now uint64, grant []byte, issued [32]byte,
		issuer ed25519.PublicKey, proof ed25519.PrivateKey, control []byte, controlProof ed25519.PrivateKey) {
		ctx, stop := context.WithTimeout(t.Context(), 60*time.Second)
		defer stop()
		result, err := wirepeer.RoadmapFixtureSelectiveWithOperator(ctx, t.TempDir(), now, grant, control, issued,
			issuer, proof, controlProof, "0", func(ctx context.Context, target [32]byte, a, b int32) error {
				if target != issued || a != 1 || b != 1 {
					return errors.New("operator preview does not match the verified target")
				}
				fmt.Println("Local synthetic lab. Commands: get clients, revoke A, help, exit. Time limit: 60s.")
				reader := bufio.NewScanner(os.Stdin)
				reader.Buffer(make([]byte, 128), 128)
				for i := 0; i < 16 && ctx.Err() == nil; i++ {
					fmt.Print("nbsr-lab> ")
					if !reader.Scan() {
						break
					}
					switch strings.TrimSpace(reader.Text()) {
					case "":
						continue
					case "get client":
						fmt.Println("Did you mean get clients?")
					case "get clients":
						fmt.Printf("A=%d B=%d authenticated application responses before decision\n", a, b)
					case "revoke A":
						return nil
					case "exit":
						return cancelled
					case "help":
						fmt.Println("get clients | revoke A | exit")
					default:
						fmt.Println("Unknown command. Type help.")
					}
				}
				return cancelled
			})
		if errors.Is(err, cancelled) {
			fmt.Println("LAB_CANCELLED no revocation applied")
			return
		}
		if err != nil || result.Target != issued || result.ARequests != 1 || result.BRequests != 2 ||
			result.Decision == ([16]byte{}) {
			t.Fatal("local selective revocation was not verified")
		}
		fmt.Println("LAB_REVOKED A active=0 fresh=denied B=same-stream")
	})
}
