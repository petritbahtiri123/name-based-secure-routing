//go:build connector_development && stage6_quic && stage11_quic && roadmap_join

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

func TestLocalApplicationListenerQUIC(t *testing.T) {
	t.Run("current", func(t *testing.T) { testLocalApplicationListenerQUIC(t, time.Now(), true) })
	t.Run("expired", func(t *testing.T) { testLocalApplicationListenerQUIC(t, time.Now().Add(-2*time.Minute), false) })
}

func testLocalApplicationListenerQUIC(t *testing.T, epoch time.Time, valid bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var receipts atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		receipts.Add(1)
		_, _ = io.WriteString(w, "operator-app")
	}))
	defer app.Close()
	origin := netip.MustParseAddrPort(app.Listener.Addr().String())
	pub, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, wire, err := issueIngress(uint64(epoch.Unix()), pub)
	if err != nil {
		t.Fatal(err)
	}
	edge, err := newRoadmapEndpoint(filepath.Join(t.TempDir(), "pki"), policy, wire, proof, 0)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort(edge.ready.Endpoint)
	if err = edge.listener.Close(); err != nil {
		t.Fatal(err)
	}
	cert, err := fixtureLeaf(edge.scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(edge.ready.CADER, cert.Leaf.Raw, 0600); err != nil {
		t.Fatal(err)
	}
	route := localApplicationRoute{policy.routePin(),
		routeHandshakeScope{edge.scope.sourceOperator, edge.scope.sourceEdge, edge.scope.destinationOperator}, edge.cert}
	var allowed atomic.Bool
	permit := func(d [32]byte) bool { return d == policy.digest && allowed.Load() }
	if _, err := bindLocalApplication(netip.AddrPortFrom(netip.IPv4Unspecified(), addr.Port()), origin, cert,
		[]localApplicationRoute{route}, permit); err == nil {
		t.Fatal("accepted non-loopback gateway")
	}
	if _, err := bindLocalApplication(addr, origin, tls.Certificate{}, []localApplicationRoute{route}, permit); err == nil {
		t.Fatal("accepted missing gateway identity")
	}
	if _, err := bindLocalApplication(addr, origin, cert, []localApplicationRoute{route, route}, permit); err == nil {
		t.Fatal("accepted ambiguous client identity")
	}
	listener, err := bindLocalApplication(addr, origin, cert, []localApplicationRoute{route}, permit)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() { done <- listener.serve(ctx) }()
	if peer, _, err := edge.dial(ctx); err == nil {
		_ = peer.Close()
		t.Fatal("revoked grant opened a route")
	}
	if got := receipts.Load(); got != 0 {
		t.Fatalf("revoked request reached origin: %d", got)
	}
	allowed.Store(true)
	peer, channel, err := edge.dial(ctx)
	if !valid {
		if err == nil {
			_ = peer.Close()
			t.Fatal("expired grant admitted against the live clock")
		}
		if receipts.Load() != 0 {
			t.Fatal("expired grant reached the origin")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	raw, err := channel.OpenFixtureStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", edge.scope.service); err != nil {
		t.Fatal(err)
	}
	if err = raw.Close(); err != nil {
		t.Fatal(err)
	}
	reply, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(reply.Body)
	_ = reply.Body.Close()
	if err != nil || reply.StatusCode != 200 || string(body) != "operator-app" || receipts.Load() != 1 {
		t.Fatalf("status=%d receipts=%d body=%q err=%v", reply.StatusCode, receipts.Load(), body, err)
	}
	cancel()
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("owned workers did not stop")
	}
	released, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal("gateway port not released:", err)
	}
	_ = released.Close()
}
