//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func TestPinnedLoopbackMemoryTLSActualApplication(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	pub, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().Unix())
	policy, wire, err := issueIngress(now, pub)
	if err != nil {
		t.Fatal(err)
	}
	scope := policy.routeScope()
	gateway, err := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	client, err := fixtureLeaf("desktop-local-transport", x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	addr := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = socket.Close()
	var receipts atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != scope.service || r.URL.Path != "/" {
			w.WriteHeader(400)
			return
		}
		receipts.Add(1)
		_, _ = io.WriteString(w, "memory-pinned-origin")
	}))
	defer origin.Close()
	pin := LocalHTTPRoute{Service: scope.service, SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, IssuerKID: scope.issuerKID, Port: uint16(scope.port), Issuer: [32]byte(policy.issuer), ClientProof: [32]byte(pub), GrantDigest: policy.digest, ClientCertificate: client.Leaf}
	var allowed atomic.Bool
	allowed.Store(true)
	listener, err := BindLocalHTTPGateway(addr, netip.MustParseAddrPort(origin.Listener.Addr().String()), gateway, []LocalHTTPRoute{pin}, func(d [32]byte) bool { return allowed.Load() && d == policy.digest }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() { done <- listener.Serve(ctx) }()
	ready := Readiness{Endpoint: addr.String(), ALPN: ALPN, QUICVersion: QUICVersion, TLSVersion: TLSVersion, ServerName: scope.destinationEdge}
	config := func() TransportSessionConfig {
		c := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, ProofPublicKey: [32]byte(pub), NowUnix: now}
		if _, e := rand.Read(c.ClientNonce[:]); e != nil {
			t.Fatal(e)
		}
		return c
	}
	for _, r := range []Readiness{{Endpoint: "192.0.2.1:443", ALPN: ALPN, QUICVersion: QUICVersion, TLSVersion: TLSVersion, ServerName: scope.destinationEdge}, {Endpoint: addr.String(), ALPN: ALPN, QUICVersion: QUICVersion, TLSVersion: TLSVersion, ServerName: scope.destinationEdge, ClientKeyDER: "not-a-key"}} {
		if p, e := DialTransportSessionPinnedLoopback(ctx, r, config(), client, gateway.Leaf); e == nil {
			_ = p.Close()
			t.Fatal("invalid readiness accepted")
		}
	}
	if p, e := DialTransportSessionPinnedLoopback(ctx, ready, config(), client, wrong.Leaf); e == nil {
		_ = p.Close()
		t.Fatal("wrong gateway pin accepted")
	}
	tampered := client
	tampered.PrivateKey = gateway.PrivateKey
	if p, e := DialTransportSessionPinnedLoopback(ctx, ready, config(), tampered, gateway.Leaf); e == nil {
		_ = p.Close()
		t.Fatal("mismatched transport private key accepted")
	}
	if receipts.Load() != 0 {
		t.Fatal("rejected attempt reached origin")
	}
	peer, err := DialTransportSessionPinnedLoopback(ctx, ready, config(), client, gateway.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ch, binding, err := peer.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(), ExactRouteGrant: wire, IssuerPublicKey: [32]byte(policy.issuer), IssuerKID: []byte(scope.issuerKID), OpenedAt: now, SignProof: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(proof, b), nil }})
	if err != nil || binding.GrantDigest != policy.digest {
		t.Fatal("grant binding", err)
	}
	stream, err := ch.OpenFixtureStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fmt.Fprintf(stream, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", scope.service); err != nil {
		t.Fatal(err)
	}
	if err = stream.Close(); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(stream), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(body) != "memory-pinned-origin" || receipts.Load() != 1 {
		t.Fatal("actual receipt mismatch", err)
	}
	cancel()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("gateway cleanup not confirmed")
	}
}
