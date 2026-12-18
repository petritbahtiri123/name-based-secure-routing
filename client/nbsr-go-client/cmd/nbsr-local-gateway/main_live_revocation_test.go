//go:build nbsr_local_runtime && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestInstalledSelectiveLiveRevocation(t *testing.T) {
	exe := os.Getenv("NBSR_RUNTIME_TEST_EXE")
	if exe == "" {
		t.Skip("production-tagged gateway executable required")
	}
	previous := gatewayExecutable
	gatewayExecutable = func() (string, error) { return exe, nil }
	defer func() { gatewayExecutable = previous }()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	releaseB := make(chan struct{})
	canceledA := make(chan struct{}, 1)
	var hits atomic.Int32
	expected := "first:later"
	prefixBytes := 6
	var origin netip.AddrPort
	hitCount := hits.Load
	awaitA := func() bool {
		select {
		case <-canceledA:
			return true
		case <-time.After(3 * time.Second):
			return false
		}
	}
	finishB := func() { close(releaseB) }
	if address := os.Getenv("NBSR_LIVE_TEST_ORIGIN"); address != "" {
		var err error
		origin, err = netip.ParseAddrPort(address)
		if err != nil || origin.Addr() != netip.MustParseAddr("127.0.0.1") {
			t.Fatal("external test origin must be loopback")
		}
		buf, err := os.ReadFile(os.Getenv("NBSR_RUNTIME_TEST_BODY"))
		if err != nil || len(buf) < 257 || len(buf) > 8192 {
			t.Fatal("invalid external proof body")
		}
		expected = string(buf)
		prefixBytes = 256
		readReceipts := func() []byte {
			raw, err := os.ReadFile(os.Getenv("NBSR_RUNTIME_TEST_RECEIPTS"))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		hitCount = func() int32 { return int32(bytes.Count(readReceipts(), []byte("GET /\n"))) }
		awaitA = func() bool {
			stop := time.Now().Add(3 * time.Second)
			for time.Now().Before(stop) {
				if bytes.Contains(readReceipts(), []byte("A_UPSTREAM_CANCELLED\n")) {
					return true
				}
				time.Sleep(20 * time.Millisecond)
			}
			return false
		}
		finishB = func() {
			if err := os.WriteFile(os.Getenv("NBSR_LIVE_TEST_RELEASE"), []byte("release"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			client := hits.Add(1)
			w.Header().Set("Content-Length", fmt.Sprint(len(expected)))
			_, _ = io.WriteString(w, expected[:prefixBytes])
			w.(http.Flusher).Flush()
			if client == 1 {
				<-r.Context().Done()
				canceledA <- struct{}{}
				return
			}
			select {
			case <-releaseB:
				_, _ = io.WriteString(w, expected[prefixBytes:])
			case <-r.Context().Done():
			}
		}))
		defer func() { app.CloseClientConnections(); app.Close() }()
		origin = netip.MustParseAddrPort(app.Listener.Addr().String())

	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	addr := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = sock.Close()
	a := wirepeer.NewRoadmapRuntimeClient(t, ownedRuntimeTestDir(t), addr.String(), 60)
	b := wirepeer.NewRoadmapRuntimeClientWithTLS(t, ownedRuntimeTestDir(t), addr.String(), 60, a.GatewayTLS)
	dir := ownedRuntimeTestDir(t)
	authDir, gwDir := filepath.Join(dir, "authority"), filepath.Join(dir, "gateway")
	for _, path := range []string{authDir, gwDir} {
		if err := authority.CreateLocalOperatorDirectory(path); err != nil {
			t.Fatal(err)
		}
	}
	o := options{config: filepath.Join(dir, "runtime.json"), policy: filepath.Join(dir, "policy.json"), floor: filepath.Join(gwDir, "floor.json"),
		cert: filepath.Join(gwDir, "tls.pem"), key: filepath.Join(gwDir, "tls-key.pem"), authorityState: filepath.Join(authDir, "state.json"),
		authorityKey: filepath.Join(authDir, "operator.key")}
	key, err := x509.MarshalPKCS8PrivateKey(a.GatewayTLS.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := authority.NewLocalOperatorKey(o.authorityKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put := func(path string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		write(path, raw)
	}
	write(o.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.GatewayTLS.Certificate[0]}))
	write(o.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	proxy := netip.MustParseAddrPort("127.0.0.1:18081")
	if proxy == addr || proxy == origin {
		proxy = netip.MustParseAddrPort("127.0.0.1:18082")
	}
	cfg := runtimeConfig{Version: "nbsr-local-runtime-v1", Installation: digest32{2}, AuthorityKey: digest32(pub),
		SourceOperator: a.Route.SourceOperator, Gateway: addr, Proxy: proxy, Origin: origin, TLSCertificateSHA256: sha256.Sum256(a.GatewayTLS.Certificate[0])}
	for _, p := range []wirepeer.LocalHTTPRoute{a.Route, b.Route} {
		cfg.Routes = append(cfg.Routes, routeConfig{Service: p.Service, SourceEdge: p.SourceEdge, DestinationOperator: p.DestinationOperator,
			DestinationEdge: p.DestinationEdge, IssuerKID: p.IssuerKID, Port: p.Port, Issuer: digest32(p.Issuer), ClientProof: digest32(p.ClientProof),
			GrantDigest: digest32(p.GrantDigest), ClientCertificateDER: p.ClientCertificate.Raw})
	}
	put(o.config, cfg)
	put(o.policy, []digest32{digest32(a.Route.GrantDigest), digest32(b.Route.GrantDigest)})
	if err := ownerOperation(ctx, "init", o); err != nil {
		t.Fatal(err)
	}
	out, done := make(readyWriter, 1), make(chan error, 1)
	go func() { done <- serve(ctx, o, out) }()
	select {
	case <-out:
	case err := <-done:
		t.Fatal("gateway failed before test", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		s, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
		if err != nil {
			t.Error("gateway port not released", err)
		} else {
			_ = s.Close()
		}
	}()
	open := func(client *wirepeer.RoadmapRuntimeClient) io.ReadCloser {
		t.Helper()
		body, err := client.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		prefix := make([]byte, prefixBytes)
		if _, err = io.ReadFull(body, prefix); err != nil || string(prefix) != expected[:prefixBytes] {
			_ = body.Close()
			t.Fatal("client did not receive first bytes before revoke", err)
		}
		return body
	}
	streamA := open(a)
	defer streamA.Close()
	streamB := open(b)
	defer streamB.Close()
	put(o.policy, []digest32{digest32(b.Route.GrantDigest)})
	if err := ownerOperation(ctx, "update", o); err != nil {
		t.Fatal(err)
	}
	if !awaitA() {
		t.Fatal("A upstream request did not stop after signed update")
	}
	rest, err := io.ReadAll(streamA)
	if err == nil || len(rest) != 0 {
		t.Fatalf("A stream did not stop: %d bytes err=%v", len(rest), err)
	}
	if retry, err := a.Open(ctx); err == nil {
		_ = retry.Close()
		t.Fatal("A opened a new request")
	}
	if hitCount() != 2 {
		t.Fatal("A retry reached the origin")
	}
	finishB()
	rest, err = io.ReadAll(streamB)
	if err != nil || string(rest) != expected[prefixBytes:] {
		t.Fatalf("B lost its active stream: %q %v", rest, err)
	}
	t.Log("LIVE_REVOKE A=reset A_retry=denied_before_origin B=same_stream origin_receipts=2")
}
