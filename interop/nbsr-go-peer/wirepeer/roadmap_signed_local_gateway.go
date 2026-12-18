//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

type RoadmapLocalGatewayBinder func(netip.AddrPort, func([32]byte) bool) (io.Closer, error)

type roadmapServedGateway struct {
	native *localApplicationListener
	cancel context.CancelFunc
	done   chan error
}

func (g *roadmapServedGateway) Close() error {
	g.cancel()
	closeErr := g.native.Close()
	serveErr := <-g.done
	if closeErr != nil {
		return closeErr
	}
	return serveErr
}

// Build-tagged fixture: owns the two clients, synthetic PKI and mock app.
// The callback owns all decisions about whether startup may open the socket.
func RunRoadmapSignedLocalGateway(t *testing.T, ctx context.Context, dir string,
	run func(addr, origin netip.AddrPort, a, b [32]byte, bind RoadmapLocalGatewayBinder, check func(bool, bool)),
) {
	t.Helper()
	scope := (ingressPolicy{}).routeScope()
	leaf, err := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/" || r.Host != scope.service {
			t.Error("unexpected request for mock application")
			w.WriteHeader(400)
			return
		}
		hits.Add(1)
		_, _ = io.WriteString(w, "operator-app")
	}))
	defer app.Close()
	origin := netip.MustParseAddrPort(app.Listener.Addr().String())
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	addr := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	makeClient := func(name string) *roadmapEndpoint {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p, grant, err := issueIngress(now, pub)
		if err != nil {
			t.Fatal(err)
		}
		c, err := newRoadmapEndpoint(filepath.Join(dir, name), p, grant, key, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.listener.Close(); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(c.ready.CADER, leaf.Leaf.Raw, 0600); err != nil {
			t.Fatal(err)
		}
		c.ready.Endpoint = addr.String()
		return c
	}
	a, b := makeClient("a"), makeClient("b")
	routes := make([]localApplicationRoute, 0, 2)
	for _, c := range []*roadmapEndpoint{a, b} {
		scope := routeHandshakeScope{scope.sourceOperator, scope.sourceEdge, scope.destinationOperator}
		routes = append(routes, localApplicationRoute{c.policy.routePin(), scope, c.cert})
	}
	bind := func(address netip.AddrPort, permit func([32]byte) bool) (io.Closer, error) {
		if address != addr {
			return nil, errIngress
		}
		l, err := bindLocalApplication(address, origin, leaf, routes, permit)
		if err != nil {
			return nil, err
		}
		serving, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- l.serve(serving) }()
		return &roadmapServedGateway{l, cancel, done}, nil
	}
	check := func(allowA, allowB bool) {
		t.Helper()
		for _, tc := range []struct {
			c     *roadmapEndpoint
			allow bool
		}{{a, allowA}, {b, allowB}} {
			before := hits.Load()
			peer, channel, err := tc.c.dial(ctx)
			if !tc.allow {
				if peer != nil {
					_ = peer.Close()
				}
				if err == nil || hits.Load() != before {
					t.Fatal("denied grant not confined")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			func() {
				defer peer.Close()
				stream, err := channel.OpenFixtureStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = fmt.Fprintf(stream, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", scope.service); err != nil {
					t.Fatal(err)
				}
				if err := stream.Close(); err != nil {
					t.Fatal(err)
				}
				resp, err := http.ReadResponse(bufio.NewReader(stream), nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || string(body) != "operator-app" || hits.Load() != before+1 {
					t.Fatalf("allowed grant produced unexpected receipt: %v", err)
				}
			}()
		}
	}
	run(addr, origin, a.policy.digest, b.policy.digest, bind, check)
}

type RoadmapRuntimeClient struct {
	GatewayTLS tls.Certificate
	Route      LocalHTTPRoute
	Transport  *roadmapEndpoint
}

func NewRoadmapRuntimeClient(t *testing.T, dir, gateway string, lifetime uint64) *RoadmapRuntimeClient {
	return NewRoadmapRuntimeClientWithTLS(t, dir, gateway, lifetime, tls.Certificate{})
}

func NewRoadmapRuntimeClientWithTLS(t *testing.T, dir, gateway string, lifetime uint64, tlsCert tls.Certificate) *RoadmapRuntimeClient {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, grant, err := issueIngressWindow(uint64(time.Now().Unix()), pub, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	return newRoadmapRuntimeClientWithGrant(t, dir, gateway, tlsCert, key, p, grant)
}

// NewRoadmapRuntimeClientForProvisionedGrant is a tagged test helper, never
// present in the installed binary. It does not issue or admit any grant.
func NewRoadmapRuntimeClientForProvisionedGrant(t *testing.T, dir, gateway string, route LocalHTTPRoute, proof ed25519.PrivateKey, grant []byte) *RoadmapRuntimeClient {
	t.Helper()
	addr, err := netip.ParseAddrPort(gateway)
	if err != nil || addr.Addr() != netip.MustParseAddr("127.0.0.1") || addr.Port() == 0 ||
		len(proof) != ed25519.PrivateKeySize || len(grant) == 0 || len(grant) > 4096 ||
		route.GrantDigest != sha256.Sum256(grant) || route.ClientProof != [32]byte(proof.Public().(ed25519.PublicKey)) {
		t.Fatal("invalid local provisioned grant fixture")
	}
	scope := ingressRouteScope{route.SourceOperator, route.SourceEdge, route.DestinationOperator, route.DestinationEdge, route.Service, route.IssuerKID, uint64(route.Port)}
	policy := ingressPolicy{now: uint64(time.Now().Unix()), issuer: ed25519.PublicKey(route.Issuer[:]),
		proof: ed25519.PublicKey(route.ClientProof[:]), digest: route.GrantDigest, scope: &scope}
	return newRoadmapRuntimeClientWithGrant(t, dir, gateway, tls.Certificate{}, proof, policy, grant)
}

func newRoadmapRuntimeClientWithGrant(t *testing.T, dir, gateway string, tlsCert tls.Certificate, key ed25519.PrivateKey, p ingressPolicy, grant []byte) *RoadmapRuntimeClient {
	t.Helper()
	c, err := newRoadmapEndpoint(filepath.Join(dir, "private-client"), p, grant, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.listener.Close(); err != nil {
		t.Fatal(err)
	}
	scope := p.routeScope()
	if len(tlsCert.Certificate) == 0 {
		tlsCert, err = fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(c.ready.CADER, tlsCert.Certificate[0], 0600); err != nil {
		t.Fatal(err)
	}
	c.ready.Endpoint = gateway
	return &RoadmapRuntimeClient{tlsCert, LocalHTTPRoute{Service: scope.service, SourceOperator: scope.sourceOperator,
		SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge,
		Port: uint16(scope.port), IssuerKID: scope.issuerKID, Issuer: [32]byte(p.issuer), ClientProof: [32]byte(p.proof), GrantDigest: p.digest,
		ClientCertificate: c.cert}, c}
}

type roadmapHTTPBody struct {
	io.ReadCloser
	peer *TransportSession
}

func (b *roadmapHTTPBody) Close() error {
	err := b.ReadCloser.Close()
	_ = b.peer.Close()
	return err
}

func (f *RoadmapRuntimeClient) Open(ctx context.Context) (io.ReadCloser, error) {
	client := *f.Transport
	client.policy.now = uint64(time.Now().Unix())
	peer, ch, err := client.dial(ctx)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = peer.Close()
		}
	}()
	raw, err := ch.OpenFixtureStream(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", f.Route.Service); err != nil {
		return nil, err
	}
	if err = raw.Close(); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		_ = resp.Body.Close()
		return nil, errIngress
	}
	ok = true
	return &roadmapHTTPBody{resp.Body, peer}, nil
}

func (f *RoadmapRuntimeClient) Fetch(ctx context.Context) (string, error) {
	body, err := f.Open(ctx)
	if err != nil {
		return "", err
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, localRuntimeResponseMaxBytes+1))
	return string(b), err
}
