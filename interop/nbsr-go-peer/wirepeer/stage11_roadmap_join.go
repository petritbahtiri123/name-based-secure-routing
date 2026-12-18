//go:build connector_development && stage6_quic && stage11_quic && roadmap_join

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"

	quic "github.com/quic-go/quic-go"
)

const maxRoadmapOriginBody = 4096

var errRoadmapOrigin = errors.New("development origin configuration rejected")

// configuredRoadmapOrigin accepts only the two origin fields, and only an exact
// IPv4 loopback endpoint owned by this lab run. It is not a runtime resolver.
func configuredRoadmapOrigin(raw []byte, owned []netip.AddrPort) (netip.AddrPort, error) {
	var zero netip.AddrPort
	if len(raw) == 0 || len(raw) > 256 {
		return zero, errRoadmapOrigin
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return zero, errRoadmapOrigin
	}
	var host string
	var port uint16
	seen := make(map[string]bool, 2)
	for d.More() {
		token, err := d.Token()
		field, ok := token.(string)
		if err != nil || !ok || seen[field] {
			return zero, errRoadmapOrigin
		}
		seen[field] = true
		switch field {
		case "host":
			err = d.Decode(&host)
		case "port":
			err = d.Decode(&port)
		default:
			return zero, errRoadmapOrigin
		}
		if err != nil {
			return zero, errRoadmapOrigin
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || host != "127.0.0.1" || port == 0 {
		return zero, errRoadmapOrigin
	}
	if _, err := d.Token(); err != io.EOF {
		return zero, errRoadmapOrigin
	}
	target := netip.AddrPortFrom(netip.MustParseAddr(host), port)
	if !slices.Contains(owned, target) {
		return zero, errRoadmapOrigin
	}
	return target, nil
}

// RoadmapFixtureConfiguredApplication selects a caller-owned, isolated origin
// from fixture configuration. Only a fixed HTTP GET / is emitted after admission.
func RoadmapFixtureConfiguredApplication(ctx context.Context, dir string, now uint64, grant []byte, issuedDigest [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, raw []byte, owned []netip.AddrPort) ([32]byte, []byte, error) {
	target, err := configuredRoadmapOrigin(raw, owned)
	if err != nil {
		return [32]byte{}, nil, err
	}
	return roadmapFixtureApplication(ctx, dir, now, grant, issuedDigest, issuer, proof, target)
}

// RoadmapFixtureApplication retains the original single synthetic origin proof.
func RoadmapFixtureApplication(ctx context.Context, dir string, now uint64, grant []byte, issuedDigest [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey) ([32]byte, error) {
	var hits atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits.Add(1)
		_, _ = io.WriteString(w, "OK")
	}))
	defer app.Close()
	target := netip.MustParseAddrPort(app.Listener.Addr().String())
	digest, body, err := roadmapFixtureApplication(ctx, dir, now, grant, issuedDigest, issuer, proof, target)
	if err != nil {
		return [32]byte{}, err
	}
	if hits.Load() != 1 || string(body) != "OK" {
		return [32]byte{}, errors.New("mock app receipt not confirmed")
	}
	return digest, nil
}

func roadmapFixtureApplication(ctx context.Context, dir string, now uint64, grant []byte, issuedDigest [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, target netip.AddrPort) ([32]byte, []byte, error) {
	var zero [32]byte
	if sha256.Sum256(grant) != issuedDigest || len(proof) != ed25519.PrivateKeySize {
		return zero, nil, errIngress
	}
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	server, err := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return zero, nil, err
	}
	client, err := fixtureLeaf(scope.sourceEdge, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return zero, nil, err
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(client.Leaf)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool,
		SessionTicketsDisabled: true}, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 2, MaxIncomingUniStreams: -1})
	if err != nil {
		return zero, nil, err
	}
	defer listener.Close()
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		return zero, nil, err
	}
	ready := Readiness{Endpoint: listener.Addr().String(), ServerName: scope.destinationEdge, ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion,
		CADER: filepath.Join(dir, "ca.der"), ClientCertDER: filepath.Join(dir, "client.der"), ClientKeyDER: filepath.Join(dir, "client-key.der")}
	for path, raw := range map[string][]byte{ready.CADER: server.Leaf.Raw, ready.ClientCertDER: client.Leaf.Raw, ready.ClientKeyDER: key} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			return zero, nil, err
		}
		defer os.Remove(path)
	}
	var dialer net.Dialer
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != target.String() {
			return nil, errRoadmapOrigin
		}
		return dialer.DialContext(ctx, network, address)
	}}
	defer transport.CloseIdleConnections()
	origin := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	pub := proof.Public().(ed25519.PublicKey)
	policy := ingressPolicy{now: now, issuer: issuer, proof: pub, digest: issuedDigest, scope: &scope}
	result := make(chan error, 1)
	gatewayDigest := make(chan [32]byte, 1)
	go func() {
		result <- func() error {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return err
			}
			defer conn.CloseWithError(0, "")
			state := conn.ConnectionState()
			if state.Used0RTT || state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.PeerCertificates) != 1 || !state.TLS.PeerCertificates[0].Equal(client.Leaf) {
				return errIngress
			}
			stream, err := policy.acceptBoundGate(ctx, conn, nil, func(accept Envelope) bool {
				gatewayDigest <- [32]byte(bytesValue(accept.Body[3]))
				return false
			})
			if err != nil {
				return err
			}
			var marker [1]byte
			if _, err := io.ReadFull(stream, marker[:]); err != nil {
				return err
			}
			if marker[0] != 1 {
				return errIngress
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+target.String()+"/", nil)
			if err != nil {
				return err
			}
			resp, err := origin.Do(req)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, maxRoadmapOriginBody+1))
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || len(body) == 0 || len(body) > maxRoadmapOriginBody {
				return errIngress
			}
			if _, err = stream.Write(body); err != nil {
				return err
			}
			if err = stream.Close(); err != nil {
				return err
			}
			// Observe the client's receipt before closing the QUIC connection.
			var ack [1]byte
			if _, err = io.ReadFull(stream, ack[:]); err != nil {
				return err
			}
			if ack[0] != 2 {
				return errIngress
			}
			return nil
		}()
	}()
	hello := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(),
		SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator,
		DestinationEdge: scope.destinationEdge, ProofPublicKey: [32]byte(pub), NowUnix: now}
	if _, err := rand.Read(hello.ClientNonce[:]); err != nil {
		return zero, nil, err
	}
	peer, err := DialTransportSession(ctx, ready, hello)
	if err != nil {
		return zero, nil, err
	}
	defer peer.Close()
	ch, binding, err := peer.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(),
		ExactRouteGrant: grant, IssuerPublicKey: [32]byte(issuer), IssuerKID: []byte(scope.issuerKID), OpenedAt: now,
		SignProof: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(proof, b), nil }})
	if err != nil {
		return zero, nil, err
	}
	if binding.GrantDigest != issuedDigest {
		return zero, nil, errIngress
	}
	stream, err := ch.OpenFixtureStream(ctx)
	if err != nil {
		return zero, nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return zero, nil, errIngress
	}
	if err = stream.(*quic.Stream).SetDeadline(deadline); err != nil {
		return zero, nil, err
	}
	if _, err = stream.Write([]byte{1}); err != nil {
		return zero, nil, err
	}
	body, err := io.ReadAll(io.LimitReader(stream, maxRoadmapOriginBody+1))
	if err != nil || len(body) == 0 || len(body) > maxRoadmapOriginBody {
		return zero, nil, errors.New("bounded origin response not confirmed")
	}
	if _, err = stream.Write([]byte{2}); err != nil {
		return zero, nil, err
	}
	select {
	case err = <-result:
		if err != nil {
			return zero, nil, err
		}
		select {
		case observed := <-gatewayDigest:
			if observed != issuedDigest {
				return zero, nil, errIngress
			}
			return observed, body, nil
		default:
			return zero, nil, errIngress
		}
	case <-ctx.Done():
		return zero, nil, ctx.Err()
	}
}
