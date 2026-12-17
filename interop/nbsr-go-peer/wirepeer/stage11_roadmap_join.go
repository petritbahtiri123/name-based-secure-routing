//go:build connector_development && stage6_quic && stage11_quic && roadmap_join

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"

	quic "github.com/quic-go/quic-go"
)

// RoadmapFixtureApplication proves one exact authority-issued grant reaches a
// loopback mock app. Both the scope and issuer pin are provisioned independently
// of the presented grant. This fixture has no remotely configurable target.
func RoadmapFixtureApplication(ctx context.Context, dir string, now uint64, grant []byte, issuedDigest [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey) ([32]byte, error) {
	var zero [32]byte
	if sha256.Sum256(grant) != issuedDigest || len(proof) != ed25519.PrivateKeySize {
		return zero, errIngress
	}
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	server, err := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return zero, err
	}
	client, err := fixtureLeaf(scope.sourceEdge, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return zero, err
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(client.Leaf)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool,
		SessionTicketsDisabled: true}, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 2, MaxIncomingUniStreams: -1})
	if err != nil {
		return zero, err
	}
	defer listener.Close()
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		return zero, err
	}
	ready := Readiness{Endpoint: listener.Addr().String(), ServerName: scope.destinationEdge, ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion,
		CADER: filepath.Join(dir, "ca.der"), ClientCertDER: filepath.Join(dir, "client.der"), ClientKeyDER: filepath.Join(dir, "client-key.der")}
	for path, raw := range map[string][]byte{ready.CADER: server.Leaf.Raw, ready.ClientCertDER: client.Leaf.Raw, ready.ClientKeyDER: key} {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			return zero, err
		}
		defer os.Remove(path)
	}
	var hits atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/joined" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits.Add(1)
		_, _ = io.WriteString(w, "OK")
	}))
	defer app.Close()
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
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, app.URL+"/joined", nil)
			if err != nil {
				return err
			}
			resp, err := app.Client().Do(req)
			if err != nil {
				return err
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 3))
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 || string(body) != "OK" {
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
		return zero, err
	}
	peer, err := DialTransportSession(ctx, ready, hello)
	if err != nil {
		return zero, err
	}
	defer peer.Close()
	ch, binding, err := peer.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(),
		ExactRouteGrant: grant, IssuerPublicKey: [32]byte(issuer), IssuerKID: []byte(scope.issuerKID), OpenedAt: now,
		SignProof: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(proof, b), nil }})
	if err != nil {
		return zero, err
	}
	if binding.GrantDigest != issuedDigest {
		return zero, errIngress
	}
	stream, err := ch.OpenFixtureStream(ctx)
	if err != nil {
		return zero, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return zero, errIngress
	}
	if err = stream.(*quic.Stream).SetDeadline(deadline); err != nil {
		return zero, err
	}
	if _, err = stream.Write([]byte{1}); err != nil {
		return zero, err
	}
	var body [2]byte
	if _, err = io.ReadFull(stream, body[:]); err != nil || string(body[:]) != "OK" {
		return zero, errors.New("mock app receipt not confirmed")
	}
	if _, err = stream.Write([]byte{2}); err != nil {
		return zero, err
	}
	select {
	case err = <-result:
		if err != nil {
			return zero, err
		}
		if hits.Load() != 1 {
			return zero, errIngress
		}
		select {
		case observed := <-gatewayDigest:
			if observed != issuedDigest {
				return zero, errIngress
			}
			return observed, nil
		default:
			return zero, errIngress
		}
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}
