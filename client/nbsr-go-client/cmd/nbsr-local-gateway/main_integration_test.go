//go:build nbsr_local_runtime && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type readyWriter chan []byte

func (w readyWriter) Write(p []byte) (int, error) { w <- append([]byte(nil), p...); return len(p), nil }

// Resolve only directories created by the test. The runtime continues to
// reject aliases in caller-supplied paths.
func ownedRuntimeTestDir(t *testing.T) string {
	t.Helper()
	supplied := t.TempDir()
	resolved, err := filepath.EvalSymlinks(supplied)
	if err != nil {
		t.Fatalf("resolve owned runtime test directory %q: %v", supplied, err)
	}
	t.Logf("owned runtime test directory: supplied=%q resolved=%q", supplied, resolved)
	return resolved
}

func TestInstalledStartServesConfiguredOrigin(t *testing.T) {
	runInstalledStart(t, func(t *testing.T, dir, gateway string, lifetime uint64) *wirepeer.RoadmapRuntimeClient {
		return wirepeer.NewRoadmapRuntimeClient(t, dir, gateway, lifetime)
	})
}

func TestInstalledStartServesResolverBoundOrigin(t *testing.T) {
	if os.Getenv("NBSR_RUNTIME_TEST_RESOLVER") != "1" {
		t.Skip("requires the local Name Node proof")
	}
	runInstalledStart(t, newResolverBoundRuntimeClient)
}

func runInstalledStart(t *testing.T, newClient func(*testing.T, string, string, uint64) *wirepeer.RoadmapRuntimeClient) {
	t.Helper()
	exe := os.Getenv("NBSR_RUNTIME_TEST_EXE")
	if exe == "" {
		t.Skip("production-tagged gateway executable required")
	}
	previous := gatewayExecutable
	gatewayExecutable = func() (string, error) { return exe, nil }
	defer func() { gatewayExecutable = previous }()
	tmp := ownedRuntimeTestDir(t)
	authDir, gwDir := filepath.Join(tmp, "operator"), filepath.Join(tmp, "gateway")
	for _, dir := range []string{authDir, gwDir} {
		if err := authority.CreateLocalOperatorDirectory(dir); err != nil {
			t.Fatal(err)
		}
	}
	o := options{config: filepath.Join(tmp, "runtime.json"), policy: filepath.Join(tmp, "policy.json"),
		floor: filepath.Join(gwDir, "floor.json"), cert: filepath.Join(gwDir, "tls.pem"), key: filepath.Join(gwDir, "tls-key.pem"),
		authorityState: filepath.Join(authDir, "state.json"), authorityKey: filepath.Join(authDir, "operator.key")}
	pub, err := authority.NewLocalOperatorKey(o.authorityKey)
	if err != nil {
		t.Fatal("operator key:", err)
	}
	sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	bound := sock.LocalAddr().(*net.UDPAddr).AddrPort()
	_ = sock.Close()
	var hits atomic.Int32
	hitCount := hits.Load
	expected := "my configured local application"
	var origin netip.AddrPort
	if address := os.Getenv("NBSR_RUNTIME_TEST_ORIGIN"); address != "" {
		var err error
		origin, err = netip.ParseAddrPort(address)
		if err != nil || origin.Addr() != netip.MustParseAddr("127.0.0.1") {
			t.Fatal("configured proof origin must be IPv4 loopback")
		}
		content, err := os.ReadFile(os.Getenv("NBSR_RUNTIME_TEST_BODY"))
		if err != nil || len(content) == 0 || len(content) > 8192 {
			t.Fatal("request proof body unavailable")
		}
		expected = string(content)
		receipts := os.Getenv("NBSR_RUNTIME_TEST_RECEIPTS")
		hitCount = func() int32 {
			raw, err := os.ReadFile(receipts)
			if err != nil {
				t.Fatal("origin receipt unavailable")
			}
			return int32(bytes.Count(raw, []byte("GET /\n")))
		}
	} else {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, expected)
		}))
		defer app.Close()
		origin = netip.MustParseAddrPort(app.Listener.Addr().String())
	}
	previewPath := os.Getenv("NBSR_RUNTIME_TEST_PREVIEW")
	lifetime := uint64(60)
	if previewPath != "" {
		lifetime = 300
	}
	f := newClient(t, tmp, bound.String(), lifetime)
	key, err := x509.MarshalPKCS8PrivateKey(f.GatewayTLS.PrivateKey)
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
	write(o.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.GatewayTLS.Certificate[0]}))
	write(o.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	p := f.Route
	proxy := netip.MustParseAddrPort("127.0.0.1:18081")
	if proxy == bound || proxy == origin {
		proxy = netip.MustParseAddrPort("127.0.0.1:18082")
	}
	cfg := runtimeConfig{Version: "nbsr-local-runtime-v1", Installation: digest32{1}, AuthorityKey: digest32(pub),
		SourceOperator: p.SourceOperator, Gateway: bound, Proxy: proxy, Origin: origin, TLSCertificateSHA256: sha256.Sum256(f.GatewayTLS.Certificate[0]),
		Routes: []routeConfig{{Service: p.Service, SourceEdge: p.SourceEdge, DestinationOperator: p.DestinationOperator,
			DestinationEdge: p.DestinationEdge, IssuerKID: p.IssuerKID, Port: p.Port, Issuer: digest32(p.Issuer),
			ClientProof: digest32(p.ClientProof), GrantDigest: digest32(p.GrantDigest), ClientCertificateDER: p.ClientCertificate.Raw}}}
	put(o.config, cfg)
	original := []digest32{digest32(p.GrantDigest)}
	put(o.policy, original)

	released := func() {
		t.Helper()
		s, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bound))
		if err != nil {
			t.Fatal("runtime port was not closed", err)
		}
		_ = s.Close()
	}
	duration := 20 * time.Second
	if previewPath != "" {
		duration = 245 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), duration)
	defer cancel()
	if err := serve(ctx, o, io.Discard); err == nil {
		t.Fatal("unprovisioned runtime started")
	}
	released()
	if err := ownerOperation(ctx, "init", o); err != nil {
		t.Fatal("owner init:", err)
	}
	if err := ownerOperation(ctx, "init", o); err == nil {
		t.Fatal("provision overwrote stored trust")
	}

	if previewPath != "" {
		runBrowserPreview(t, ctx, o, f, previewPath, expected)
		return
	}
	run := func(allow bool) {
		t.Helper()
		phase, stop := context.WithCancel(ctx)
		defer stop()
		out := make(readyWriter, 1)
		done := make(chan error, 1)
		go func() { done <- serve(phase, o, out) }()
		select {
		case b := <-out:
			if !bytes.Contains(b, []byte("LOCAL_GATEWAY_ACTIVE")) {
				t.Fatal(string(b))
			}
		case err := <-done:
			t.Fatalf("native runtime launch: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		before := hitCount()
		got, err := f.Fetch(phase)
		if allow {
			if err != nil || got != expected || hitCount() != before+1 {
				t.Fatalf("configured origin receipt did not match: response_bytes=%d err=%v", len(got), err)
			}
		} else if err == nil || hitCount() != before {
			t.Fatal("removed grant reached app")
		}
		stop()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		released()
	}
	run(true)
	if py := os.Getenv("NBSR_RUNTIME_TEST_PYTHON"); py != "" {
		cmd := exec.CommandContext(ctx, py, "-B", "-m", "nbsr.operator_cli", "start", "--profile", "local",
			"--config", o.config, "--gateway-exe", exe, "--policy", o.policy, "--retained-state", o.floor,
			"--tls-cert", o.cert, "--tls-key", o.key, "--authority-state", o.authorityState, "--authority-key", o.authorityKey,
			"--run-seconds", "2")
		cmd.Dir = os.Getenv("NBSR_RUNTIME_TEST_CLI_ROOT")
		if cmd.Dir == "" {
			cmd.Dir = filepath.Join("..", "..", "..", "..")
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		scan := bufio.NewScanner(out)
		ok := scan.Scan() && bytes.Contains(scan.Bytes(), []byte("LOCAL_GATEWAY_ACTIVE"))
		before := hitCount()
		got, trafficErr := f.Fetch(ctx)
		_, readErr := io.Copy(io.Discard, out)
		if err := cmd.Wait(); err != nil || readErr != nil || !ok || trafficErr != nil || got != expected || hitCount() != before+1 {
			t.Fatalf("actual nbsrctl start: ready=%t wait=%v traffic=%v", ok, err, trafficErr)
		}
		released()
		digest := sha256.Sum256([]byte(got))
		t.Logf("actual nbsrctl start admitted real QUIC: bytes=%d SHA256=%s, bounded stop released UDP", len(got), hex.EncodeToString(digest[:]))
	}
	put(o.policy, []digest32{})
	if err := ownerOperation(ctx, "update", o); err != nil {
		t.Fatal(err)
	}
	put(o.policy, original)
	if err := serve(ctx, o, io.Discard); err == nil {
		t.Fatal("stale runtime policy started")
	}
	released()
	put(o.policy, []digest32{})
	run(false)
}
