package proxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
)

type serviceFixtureClock uint64

func (c *serviceFixtureClock) NowUnix() uint64 { return uint64(*c) }

type fixtureOpen func(context.Context, *resolution.MappedRoute) (io.ReadWriteCloser, error)

func (f fixtureOpen) OpenVerifiedRoute(ctx context.Context, r *resolution.MappedRoute) (io.ReadWriteCloser, error) {
	return f(ctx, r)
}

func TestServiceProxyLoopbackOnly(t *testing.T) {
	for _, host := range []string{"0.0.0.0", "::", "127.0.0.2", "192.0.2.1", "::ffff:127.0.0.1"} {
		if _, err := listenService(netip.AddrPortFrom(netip.MustParseAddr(host), 0), serviceTarget{}, nil, ServerLimits{}); !errors.Is(err, ErrInvalidServerLimits) {
			t.Fatalf("host=%s err=%v", host, err)
		}
	}
}

func TestServiceProxyAdmission(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		deny         error
		opened       bool
	}{
		{"allow", "service.example:8443", nil, true},
		{"wrong-name", "other.example:8443", ErrUnresolvedTarget, false},
		{"wrong-port", "service.example:8080", ErrUnresolvedTarget, false},
		{"revoked", "service.example:8443", authority.ErrRevoked, true},
		{"stale", "service.example:8443", authority.ErrStaleGeneration, true},
		{"lost-readiness", "service.example:8443", authority.ErrNotReady, true},
		{"mapping-expired", "service.example:8443", authority.ErrNotReady, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := serviceFixtureClock(100)
			store, err := corestate.NewStore(corestate.Limits{
				MaxGenerations: 1, MaxMappings: 1, MaxServices: 1, MaxStreams: 1, MaxMappingBytes: 32768, MaxServiceBytes: 1, MaxStreamBytes: 1,
				MaxServiceIdentityBytes: 64, MaxPolicyContextBytes: 64, MaxCanonicalNameBytes: 253, MaxRouteIntentBytes: 4096, MaxTargetEdgeBytes: 1024,
			}, &now, nil)
			if err != nil {
				t.Fatal(err)
			}
			canonical := []byte("stage6 test route")
			intent := authority.RouteIntent{Canonical: canonical, Digest: authority.RouteIntentDigest(sha256.Sum256(canonical)), ServiceIdentity: "service.example", SourceOperator: "source", SourceEdge: "source-edge", TargetOperator: "target", TargetEdges: []string{"target-edge"}, Transport: "tcp", Port: 8443, RecordSequence: 1, PolicyHash: authority.PolicyDigest{1}, RouteID: [16]byte{1}, LeaseID: [16]byte{2}, ExpiresAt: 180}
			result, err := resolution.NewResult(resolution.ResultInput{PresentationName: "service.example", ServiceIdentity: intent.ServiceIdentity, Intent: intent, RecordExpiresAt: 150}, 100)
			if err != nil {
				t.Fatal(err)
			}
			mapping, err := store.AddMapping(result.MappingSpec("test"))
			if err != nil {
				t.Fatal(err)
			}
			ready, opened := true, false
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			opener := fixtureOpen(func(ctx context.Context, route *resolution.MappedRoute) (io.ReadWriteCloser, error) {
				opened = true
				info, err := route.Context()
				if err != nil || info.MappingID != mapping.ID || info.ServiceDigest != result.ServiceDigest || info.Intent.Port != 8443 || info.ServiceIdentity != intent.ServiceIdentity {
					t.Fatal("route mismatch")
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("missing deadline")
				}
				switch tc.name {
				case "lost-readiness":
					ready = false
				case "mapping-expired":
					now = 150
				case "revoked", "stale":
					return nil, tc.deny
				}
				return a, nil
			})
			proxy, err := listenService(netip.MustParseAddrPort("127.0.0.1:0"), serviceTarget{store, mapping.ID, func() bool { return ready }}, opener, ServerLimits{MaxConnections: 1, MaxRequestBytes: 1024, HandshakeTimeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			defer proxy.Close()
			conn, err := net.DialTimeout("tcp", proxy.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err = conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\n\r\nhello", tc.target); err != nil {
				t.Fatal(err)
			}
			flow, route, err := proxy.AcceptRoute(context.Background())
			if !errors.Is(err, tc.deny) || opened != tc.opened {
				t.Fatalf("opened=%t err=%v", opened, err)
			}
			if tc.deny == nil {
				payload := make([]byte, 5)
				if _, err := io.ReadFull(flow.Downstream, payload); err != nil || string(payload) != "hello" {
					t.Fatal("lost buffered payload")
				}
				if err = flow.Downstream.Close(); err != nil {
					t.Fatal(err)
				}
				if err = route.Close(); err != nil {
					t.Fatal(err)
				}
			} else if route != nil || flow.Downstream != nil {
				t.Fatal("denied stream escaped")
			}
			reply, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if tc.deny == nil {
				want = "HTTP/1.1 200 Connection Established\r\n\r\n"
			}
			if string(reply) != want {
				t.Fatalf("unexpected proxy reply %q", reply)
			}
			if proxy.server.Usage().ActiveConnections != 0 || proxy.server.correlator.flows.Usage().Entries != 0 {
				t.Fatal("flow leaked")
			}
			if tc.name != "mapping-expired" {
				if err = store.RemoveMapping(mapping.ID); err != nil {
					t.Fatal(err)
				}
			}
			if store.Usage().Mappings != 0 {
				t.Fatal("mapping retained")
			}
		})
	}
}
