//go:build connector_development && stage6_quic && stage11_quic && roadmap_join

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

func TestPinnedLocalApplicationQUIC(t *testing.T) {
	var receipts atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/" {
			t.Error("origin request scope")
			w.WriteHeader(400)
			return
		}
		receipts.Add(1)
		_, _ = io.WriteString(w, "operator-app")
	}))
	defer app.Close()
	pub, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		deny       bool
	}{
		{"revoked", "/", true}, {"wrong-path", "/other", false}, {"allowed", "/", false},
	} {
		deny := tc.deny
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			policy, wire, err := issueIngress(uint64(time.Now().Unix()), pub)
			if err != nil {
				t.Fatal(err)
			}
			edge, err := newRoadmapEndpoint(filepath.Join(t.TempDir(), "pki"), policy, wire, proof, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer edge.listener.Close()
			scope := edge.policy.routeScope()
			done := make(chan error, 1)
			go func() {
				conn, err := edge.listener.Accept(ctx)
				if err != nil {
					done <- err
					return
				}
				defer conn.CloseWithError(0, "")
				err = servePinnedLocalApplication(ctx, conn, edge.policy.routePin(),
					routeHandshakeScope{sourceOperator: scope.sourceOperator, sourceEdge: scope.sourceEdge, destinationOperator: scope.destinationOperator},
					edge.cert, netip.MustParseAddrPort(app.Listener.Addr().String()), func([32]byte) bool { return !deny })
				if err == errIngressRevoked {
					_ = conn.CloseWithError(fixtureRevokedCode, "revoked")
				}
				if err == nil {
					select {
					case <-conn.Context().Done():
					case <-ctx.Done():
					}
				}
				done <- err
			}()
			peer, channel, err := edge.dial(ctx)
			if peer != nil {
				defer peer.Close()
			}
			if deny {
				if err == nil || <-done != errIngressRevoked || receipts.Load() != 0 {
					t.Fatalf("denied origin: %d %v", receipts.Load(), err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			stream, err := channel.OpenFixtureStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			raw := stream.(*quic.Stream)
			deadline, _ := ctx.Deadline()
			if err := raw.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(raw, fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", tc.path, scope.service)); err != nil {
				t.Fatal(err)
			}
			if err := raw.Close(); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(raw), nil)
			if tc.path != "/" {
				if err == nil || <-done != errIngress || receipts.Load() != 0 {
					t.Fatalf("unconfigured path reached origin: %d %v", receipts.Load(), err)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != 200 || strings.TrimSpace(string(body)) != "operator-app" || receipts.Load() != 1 {
				t.Fatalf("body=%s hit=%d err=%v", body, receipts.Load(), err)
			}
			_ = peer.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
