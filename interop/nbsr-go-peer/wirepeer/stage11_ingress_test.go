//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
)

func TestStage11ClientWorker(t *testing.T) {
	if os.Getenv("NBSR_S11_WORKLOAD") != "fixture" {
		t.Skip("subprocess only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if err := RunFixtureWorkload(ctx, t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
func TestStage11Ingress(t *testing.T) {
	for _, denied := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		dir := t.TempDir()
		pair, err := OpenFixtureIngress(ctx, dir, 1750000100, denied)
		if err != nil {
			t.Fatal(err)
		}
		defer pair.Close()
		expected := FixtureOK
		if denied {
			expected = FixtureDenied
		}
		for _, exchange := range [][2]string{{FixtureConnect, FixtureAccepted}, {FixtureRequest, expected}} {
			b := make([]byte, len(exchange[0]))
			if _, err = io.ReadFull(pair.Edge, b); err != nil || string(b) != exchange[0] {
				t.Fatal("workload request", err)
			}
			if _, err = io.WriteString(pair.Edge, exchange[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err = pair.Finish(); err != nil {
			t.Fatal(err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("temporary ingress PKI remained", err)
		}
	}
}
func TestStage11Proof(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p, wire, err := issueIngress(1750000100, pub)
	if err != nil {
		t.Fatal(err)
	}
	session := &TransportSession{config: TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), DestinationEdge: ingressName, ProofPublicKey: [32]byte(pub)}}
	rand.Read(session.edgeNonce[:])
	hello := buildClientHello(session.config)
	open, _, err := buildRouteOpen(t.Context(), session, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(), ExactRouteGrant: wire,
		IssuerPublicKey: [32]byte(p.issuer), IssuerKID: []byte("stage11-fixture"), OpenedAt: p.now, SignProof: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }})
	if err != nil {
		t.Fatal(err)
	}
	check := func(allowed bool) {
		t.Helper()
		if _, err := p.verify(hello, open, session.edgeNonce[:]); (err == nil) != allowed {
			t.Fatalf("allowed=%t err=%v", allowed, err)
		}
	}
	check(true)
	// Default or missing pins cannot authorize an otherwise valid opening.
	scoped := p.routeScope()
	pin := routeOpenPin{now: p.now, port: scoped.port, service: scoped.service,
		destinationEdge: scoped.destinationEdge, issuerKID: scoped.issuerKID, issuer: p.issuer, proof: p.proof, digest: p.digest}
	for name, invalid := range map[string]func(*routeOpenPin){
		"service":   func(v *routeOpenPin) { v.service = "other.example" },
		"no issuer": func(v *routeOpenPin) { v.issuer = nil },
		"no grant":  func(v *routeOpenPin) { v.digest = [32]byte{} },
	} {
		wrong := pin
		invalid(&wrong)
		if _, err := verifyPinnedRouteOpen(wrong, hello, open, session.edgeNonce[:]); err == nil {
			t.Fatalf("accepted RouteOpen with %s", name)
		}
	}
	hello.SessionID[0] ^= 1
	check(false)
	hello.SessionID[0] ^= 1
	// Replay the previous signature with the new challenge in both fields.
	session.edgeNonce[0] ^= 1
	open.Body[3] = session.edgeNonce[:]
	check(false)
	session.edgeNonce[0] ^= 1
	check(true)
	p.digest[0] ^= 1 // a correctly signed grant outside the allowed inventory
	check(false)
	p.digest[0] ^= 1
	open.Body[5] = uint64(8080)
	check(false)
	open.Body[5] = uint64(8443)
	open.Body[7].([]byte)[0] ^= 1
	check(false)
	open.Body[7].([]byte)[0] ^= 1
	grant, err := authority.VerifyRouteGrant(wire, p.issuer, []byte("stage11-fixture"), p.now)
	if err != nil {
		t.Fatal(err)
	}
	resign := func(k ed25519.PrivateKey) {
		t.Helper()
		open.Body[6] = p.now
		transcript, err := cbor.Encode([]any{"NBSR-ROUTE-OPEN-v2", uint64(2), open.SessionID[:], open.RequestID[:], open.Body[1], grant.RouteID[:], grant.ServiceID, ingressName, session.edgeNonce[:], "tcp", uint64(8443), grant.Digest[:], p.now})
		if err != nil {
			t.Fatal(err)
		}
		open.Body[7] = ed25519.Sign(k, transcript)
	}
	// A valid signature by a different workload cannot use the original grant.
	other, wrong, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p.proof = other
	resign(wrong)
	check(false)
	p.proof = pub
	p.now = grant.ExpiresAt - 1
	resign(key)
	check(true)
	p.now = grant.ExpiresAt
	resign(key)
	check(false)
}

// Own the silent port for the whole dial. A setup error cannot satisfy this
// test because the observer must receive an Initial and the deadline must fire.
func TestStage11SilentGateway(t *testing.T) {
	for _, edge := range []string{ingressName, "destination.edge"} {
		t.Run(edge, func(t *testing.T) {
			sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer sink.Close()
			leaf, err := fixtureLeaf(clientName, x509.ExtKeyUsageClientAuth)
			if err != nil {
				t.Fatal(err)
			}
			server, err := fixtureLeaf(edge, x509.ExtKeyUsageServerAuth)
			if err != nil {
				t.Fatal(err)
			}
			key, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			ready := Readiness{Endpoint: sink.LocalAddr().String(), ServerName: edge, ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion, CADER: filepath.Join(dir, "ca"), ClientCertDER: filepath.Join(dir, "leaf"), ClientKeyDER: filepath.Join(dir, "key")}
			for path, data := range map[string][]byte{ready.CADER: server.Leaf.Raw, ready.ClientCertDER: leaf.Leaf.Raw, ready.ClientKeyDER: key} {
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			cfg := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: "workload.operator", SourceEdge: clientName, DestinationOperator: "source.operator", DestinationEdge: edge, NowUnix: 1750000100}
			if edge != ingressName {
				cfg.SourceOperator = "source.operator"
				cfg.SourceEdge = ingressName
				cfg.DestinationOperator = "destination.operator"
			}
			rand.Read(cfg.ClientNonce[:])
			rand.Read(cfg.ProofPublicKey[:])
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			peer, err := DialTransportSession(ctx, ready, cfg)
			if peer != nil {
				peer.Close()
				t.Fatal("unexpected session")
			}
			if err == nil || ctx.Err() != context.DeadlineExceeded {
				t.Fatalf("unexpected dial result: %v", err)
			}
			if err := sink.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			packet := make([]byte, 2048)
			if n, _, err := sink.ReadFrom(packet); err != nil || n < 1200 || packet[0]&0xf0 != 0xc0 {
				t.Fatalf("missing QUIC v1 Initial: %d %v", n, err)
			}
		})
	}
}

// Only the separate container controller starts this workload.
func TestStage11ContainerClient(t *testing.T) {
	if os.Getenv("NBSR_S11_WORKLOAD") != "fixture" || os.Getenv("NBSR_STAGE6_PAIR") != "vm" {
		t.Skip("isolated workload only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if err := runWorkload(ctx, t.TempDir(), containerA); err != nil {
		t.Fatal(err)
	}
}
