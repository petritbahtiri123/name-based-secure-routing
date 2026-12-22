//go:build roadmap_fixture

package client

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"sync/atomic"
	"time"

	democonfig "nbsr.local/client/nbsr-go-client/demo/internal/config"
	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// DesktopApplicationReceipt is emitted only when the actual local gateway and
// enrolled proxy deliver the owned application's unique receipt. This is a
// single-use lab proof, not browser/general service readiness.
type DesktopApplicationReceipt struct {
	HTTPStatus       int    `json:"http_status"`
	OriginHits       int32  `json:"origin_hits"`
	BodySHA256       string `json:"body_sha256"`
	CleanupConfirmed bool   `json:"cleanup_confirmed"`
}

func labTLSLeaf(name string, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: serial, DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(5 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, public, private)
	if err != nil {
		return tls.Certificate{}, err
	}
	parsed, err := x509.ParseCertificate(raw)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: private, Leaf: parsed}, nil
}
func labFreeUDP() (netip.AddrPort, error) {
	s, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		return netip.AddrPort{}, err
	}
	a := s.LocalAddr().(*net.UDPAddr).AddrPort()
	return a, s.Close()
}
func labFreeTCP() (netip.AddrPort, error) {
	s, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return netip.AddrPort{}, err
	}
	a := netip.MustParseAddrPort(s.Addr().String())
	return a, s.Close()
}

func labGatewayExecutable(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil || path == "" {
		return "", authority.ErrInvalidAuthority
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil || real != abs {
		return "", authority.ErrInvalidAuthority
	}
	info, err := os.Stat(abs)
	name := "nbsr-local-gateway"
	if goruntime.GOOS == "windows" {
		name += ".exe"
	}
	if err != nil || !info.Mode().IsRegular() || filepath.Base(abs) != name {
		return "", authority.ErrInvalidAuthority
	}
	return abs, nil
}

// ProveSignedApplication reuses the existing signed installation executable,
// the already verified reservation (same request ID), Manager, session and
// SecureRouteOpener. Only the gateway server key is placed in its private
// owned key directory; the Windows desktop proof/device use their protected profiles.
func (s *DesktopControlSession) ProveSignedApplication(ctx context.Context, gatewayPath string) (receipt DesktopApplicationReceipt, retErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.revoked || s.proofInvalid || s.client == nil || s.reservation == nil || s.proof == nil || s.applicationAttempted {
		return receipt, authority.ErrNotReady
	}
	gatewayExe, err := labGatewayExecutable(gatewayPath)
	if err != nil {
		return receipt, err
	}
	s.applicationAttempted = true
	defer func() {
		if retErr == nil && receipt.CleanupConfirmed {
			saved := receipt
			s.applicationReceipt = &saved
		}
	}()
	if err = s.refreshAuthority(ctx); err != nil {
		return receipt, err
	}
	current, err := s.client.Manager().CaptureGeneration()
	if err != nil {
		return receipt, err
	}
	if err = s.client.Manager().ValidateForNewWork(*s.reservation, current, fixture.DesktopLabNow()); err != nil {
		return receipt, err
	}
	dir, err := fixture.NewOwnedDesktopTempDir("nbsr-signed-application-")
	if err != nil {
		return receipt, err
	}
	defer func() {
		retErr = errors.Join(retErr, os.RemoveAll(dir))
		if retErr != nil {
			receipt.CleanupConfirmed = false
		}
	}()
	authDir, gwDir := filepath.Join(dir, "authority"), filepath.Join(dir, "gateway")
	for _, d := range []string{authDir, gwDir} {
		if err = authority.CreateLocalOperatorDirectory(d); err != nil {
			return receipt, err
		}
	}
	token := make([]byte, 16)
	if _, err = rand.Read(token); err != nil {
		return receipt, err
	}
	body := []byte("NBSR owned origin " + hex.EncodeToString(token))
	var hits atomic.Int32
	originSocket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return receipt, err
	}
	originAddr := netip.MustParseAddrPort(originSocket.Addr().String())
	origin := &http.Server{ReadHeaderTimeout: 2 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/" || r.Host != s.route.Intent.ServiceIdentity {
			w.WriteHeader(400)
			return
		}
		hits.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	})}
	originDone := make(chan error, 1)
	go func() { originDone <- origin.Serve(originSocket) }()
	defer func() {
		_ = origin.Close()
		e := <-originDone
		if !errors.Is(e, http.ErrServerClosed) {
			retErr = errors.Join(retErr, e)
		}
	}()
	gatewayAddr, err := labFreeUDP()
	if err != nil {
		return receipt, err
	}
	proxyAddr, err := labFreeTCP()
	if err != nil {
		return receipt, err
	}
	gatewayCert, err := labTLSLeaf("destination.edge", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return receipt, err
	}
	clientCert, err := labTLSLeaf("desktop-transport", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return receipt, err
	}
	defer clear(clientCert.PrivateKey.(ed25519.PrivateKey))
	gatewayKeyDER, err := x509.MarshalPKCS8PrivateKey(gatewayCert.PrivateKey)
	if err != nil {
		return receipt, err
	}
	defer clear(gatewayKeyDER)
	defer clear(gatewayCert.PrivateKey.(ed25519.PrivateKey))
	keyPath, statePath := filepath.Join(authDir, "operator.key"), filepath.Join(authDir, "state.json")
	operatorPublic, err := authority.NewLocalOperatorKey(keyPath)
	if err != nil {
		return receipt, err
	}
	configPath, policyPath, floorPath := filepath.Join(dir, "runtime.json"), filepath.Join(dir, "policy.json"), filepath.Join(gwDir, "floor.json")
	tlsCertPath, tlsKeyPath := filepath.Join(gwDir, "tls.pem"), filepath.Join(gwDir, "tls-key.pem")
	if err = os.WriteFile(tlsCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gatewayCert.Certificate[0]}), 0600); err != nil {
		return receipt, err
	}
	if err = os.WriteFile(tlsKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: gatewayKeyDER}), 0600); err != nil {
		return receipt, err
	}
	var installation [32]byte
	if _, err = rand.Read(installation[:]); err != nil {
		return receipt, err
	}
	digest := [32]byte(s.reservation.RouteGrantDigest())
	proofPublic := [32]byte(s.proof.PublicKey())
	certHash := sha256.Sum256(gatewayCert.Certificate[0])
	hx := func(d [32]byte) string { return hex.EncodeToString(d[:]) }
	route := map[string]any{"service": s.route.Intent.ServiceIdentity, "source_edge": s.route.Intent.SourceEdge, "destination_operator": s.route.Intent.TargetOperator, "destination_edge": "destination.edge", "issuer_kid": string(s.server.RouteIssuerKID), "port": s.route.Intent.Port, "issuer": hx(s.server.RouteIssuerPublic), "client_proof": hx(proofPublic), "grant_digest": hx(digest), "client_certificate_der": clientCert.Leaf.Raw}
	configuration := map[string]any{"version": "nbsr-local-runtime-v1", "installation": hx(installation), "authority_key": hx(operatorPublic), "source_operator": s.route.Key.SourceOperator, "gateway": gatewayAddr.String(), "reserved_proxy": proxyAddr.String(), "origin": originAddr.String(), "tls_certificate_sha256": hx(certHash), "routes": []any{route}}
	writeJSON := func(p string, v any) error {
		raw, e := json.Marshal(v)
		if e != nil {
			return e
		}
		return os.WriteFile(p, raw, 0600)
	}
	if err = writeJSON(configPath, configuration); err != nil {
		return receipt, err
	}
	if err = writeJSON(policyPath, []string{hx(digest)}); err != nil {
		return receipt, err
	}
	args := []string{"-config", configPath, "-policy", policyPath, "-retained-state", floorPath, "-tls-cert", tlsCertPath, "-tls-key", tlsKeyPath, "-authority-state", statePath, "-authority-key", keyPath}
	owner := exec.CommandContext(ctx, gatewayExe, append([]string{"-authority-mode", "init"}, args...)...)
	if out, e := owner.CombinedOutput(); e != nil {
		return receipt, fmt.Errorf("signed gateway provisioning failed: %w (%s)", e, string(out))
	}
	// Bounded lifetime ensures the real child exits gracefully without a
	// cross-process signal or leaving an authority refresh behind.
	child := exec.CommandContext(ctx, gatewayExe, append(append([]string{}, args...), "-run-seconds", "8")...)
	output, err := child.StdoutPipe()
	if err != nil {
		return receipt, err
	}
	if err = child.Start(); err != nil {
		return receipt, err
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	defer func() {
		select {
		case e := <-done:
			if e != nil {
				retErr = errors.Join(retErr, e)
			}
		case <-time.After(10 * time.Second):
			_ = child.Process.Kill()
			<-done
			retErr = errors.Join(retErr, errors.New("gateway cleanup timeout"))
		}
		if retErr == nil {
			check, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(gatewayAddr))
			if e != nil {
				retErr = errors.Join(retErr, e)
			} else {
				retErr = errors.Join(retErr, check.Close())
				receipt.CleanupConfirmed = retErr == nil
			}
		}
	}()
	var ready struct {
		Status  string `json:"status"`
		Gateway string `json:"gateway"`
		PID     int    `json:"pid"`
	}
	line, err := bufio.NewReaderSize(output, 4096).ReadSlice('\n')
	if err != nil || json.Unmarshal(line, &ready) != nil || ready.Status != "LOCAL_GATEWAY_ACTIVE" || ready.Gateway != gatewayAddr.String() || ready.PID != child.Process.Pid {
		return receipt, errors.New("signed gateway readiness unverified")
	}
	// The actual adapter and session manager consume the earlier reservation
	// by reusing the same request ID and route template. No new grant needed.
	readiness := wirepeer.Readiness{Endpoint: gatewayAddr.String(), ALPN: wirepeer.ALPN, QUICVersion: wirepeer.QUICVersion, TLSVersion: wirepeer.TLSVersion, ServerName: "destination.edge"}
	config := democonfig.Config{Client: democonfig.ClientConfig{ProxyEndpoint: proxyAddr.String(), SharedSyntheticIP: democonfig.SharedSyntheticIP}, Limits: democonfig.Limits{MaxProxyConnections: 2, MaxRequestBytes: 4096}}
	service := democonfig.ServiceFixture{Classification: democonfig.DemoFixtureClassification, PresentationName: "service-a.nbsr.test", ServiceIdentity: s.route.Intent.ServiceIdentity, Transport: s.route.Intent.Transport, Port: s.route.Intent.Port}
	dial := func(ctx context.Context, r wirepeer.Readiness, c wirepeer.TransportSessionConfig) (*wirepeer.TransportSession, error) {
		c.NowUnix = fixture.DesktopLabNow()
		return wirepeer.DialTransportSessionPinnedLoopback(ctx, r, c, clientCert, gatewayCert.Leaf)
	}
	assembly, err := assembleStandalone(config, s.route, service, readiness, s.proof, s.client, s.server.RouteIssuerKID, s.server.RouteIssuerPublic, fixture.DesktopLabNow(), dial)
	if err != nil {
		return receipt, fmt.Errorf("shared proxy assembly: %w", err)
	}
	serveCtx, stop := context.WithCancel(ctx)
	proxyDone := make(chan error, 1)
	go func() { proxyDone <- assembly.Runtime.Serve(serveCtx) }()
	defer func() {
		stop()
		closeErr := assembly.Close()
		serveErr := <-proxyDone
		if errors.Is(serveErr, context.Canceled) {
			serveErr = nil
		}
		retErr = errors.Join(retErr, closeErr, serveErr)
		s.applicationClosed = true
		if retErr == nil {
			l, e := net.Listen("tcp4", proxyAddr.String())
			if e != nil {
				retErr = errors.Join(retErr, e)
			} else {
				retErr = errors.Join(retErr, l.Close())
			}
		}
	}()
	conn, err := net.DialTimeout("tcp", assembly.Runtime.ProxyAddress(), 3*time.Second)
	if err != nil {
		return receipt, err
	}
	defer conn.Close()
	tcp := conn.(*net.TCPConn)
	_ = tcp.SetDeadline(time.Now().Add(4 * time.Second))
	// This is the genuine CONNECT path followed by a bounded GET and FIN;
	// the protected origin is never dialed directly by the client.
	if _, err = fmt.Fprintf(tcp, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", service.PresentationName, service.Port, service.PresentationName, service.Port); err != nil {
		return receipt, err
	}
	reader := bufio.NewReader(tcp)
	status, err := reader.ReadString('\n')
	if err != nil || status != "HTTP/1.1 200 Connection Established\r\n" {
		return receipt, fmt.Errorf("CONNECT did not succeed: %q %v", status, err)
	}
	for {
		line, e := reader.ReadString('\n')
		if e != nil {
			return receipt, e
		}
		if line == "\r\n" {
			break
		}
	}
	if _, err = fmt.Fprintf(tcp, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", service.ServiceIdentity); err != nil {
		return receipt, err
	}
	if err = tcp.CloseWrite(); err != nil {
		return receipt, err
	}
	reply, err := http.ReadResponse(reader, nil)
	if err != nil {
		return receipt, err
	}
	received, err := io.ReadAll(io.LimitReader(reply.Body, 8193))
	_ = reply.Body.Close()
	if err != nil || reply.StatusCode != 200 || hits.Load() != 1 || sha256.Sum256(received) != sha256.Sum256(body) {
		return receipt, errors.New("owned application receipt mismatch")
	}
	receipt = DesktopApplicationReceipt{HTTPStatus: 200, OriginHits: hits.Load(), BodySHA256: hx(sha256.Sum256(received))}
	// Withdraw the exact gateway grant through its signed owner update before
	// shutdown; this receipt is an application proof, not active cancellation.
	if err = writeJSON(policyPath, []string{}); err != nil {
		return receipt, err
	}
	update := exec.CommandContext(ctx, gatewayExe, append([]string{"-authority-mode", "update"}, args...)...)
	if err = update.Run(); err != nil {
		return receipt, err
	}
	return receipt, nil
}
