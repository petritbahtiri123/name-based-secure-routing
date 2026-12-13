//go:build connector_development && stage6_quic

package authority_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/adapter/proxy"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type fixtureClock uint64

func (c fixtureClock) NowUnix() uint64 { return uint64(c) }

// Only ephemeral fixture PKI and synchronization use private pipes.
// All control envelopes, stream credit and application bytes travel on QUIC.
type fixtureQUIC struct {
	grant []byte
	now   uint64
	ready wirepeer.Readiness
	peer  *wirepeer.TransportSession
}

func (p *fixtureQUIC) OpenVerifiedRoute(ctx context.Context, route *resolution.MappedRoute) (io.ReadWriteCloser, error) {
	info, err := route.Context()
	if err != nil || info.CanonicalName != "service.example" || info.Intent.Port != 8443 || ctx.Err() != nil || p.peer != nil {
		return nil, resolution.ErrRouteBinding
	}
	raw, err := os.ReadFile("../../../../crates/nbsr-transport/tests/fixtures/connector_gateway_route_development.json")
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	decode := func(key string) []byte {
		var h string
		if json.Unmarshal(fields[key], &h) != nil {
			return nil
		}
		value, err := hex.DecodeString(h)
		if err != nil {
			return nil
		}
		return value
	}
	issuer, kid, sessionKey := decode("issuer_key"), decode("issuer_kid"), decode("session_key")
	if len(issuer) != 32 || len(sessionKey) != 32 || len(kid) == 0 {
		return nil, wirepeer.ErrProofBinding
	}
	// This public Core test vector is confined to the development test target.
	encoded, err := os.ReadFile("../../../../vectors/core-v0.2/keys/test-only-session-ed25519-seed.hex")
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, wirepeer.ErrProofBinding
	}
	key := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), sessionKey) {
		return nil, wirepeer.ErrProofBinding
	}
	hello := wirepeer.TransportSessionConfig{SourceOperator: info.Intent.SourceOperator, SourceEdge: info.Intent.SourceEdge, DestinationOperator: info.Intent.TargetOperator, DestinationEdge: "destination.edge", ProofPublicKey: [32]byte(sessionKey), NowUnix: p.now}
	opening := wirepeer.ServiceChannelConfig{ExactRouteGrant: p.grant, IssuerPublicKey: [32]byte(issuer), IssuerKID: kid, OpenedAt: p.now,
		SignProof: func(ctx context.Context, transcript []byte) ([]byte, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return ed25519.Sign(key, transcript), nil
		}}
	for _, field := range [][]byte{hello.SessionID[:], hello.HelloRequestID[:], hello.ClientNonce[:], opening.RequestID[:], opening.ChannelID[:]} {
		rand.Read(field)
	}
	peer, err := wirepeer.DialTransportSession(ctx, p.ready, hello)
	if err != nil {
		return nil, err
	}
	p.peer = peer
	stop := context.AfterFunc(ctx, func() { peer.Close() })
	defer stop()
	channel, accepted, err := peer.OpenServiceChannel(ctx, opening)
	if err != nil {
		return nil, err
	}
	if accepted.ServiceIdentity != info.ServiceIdentity || accepted.RouteID != info.Intent.RouteID || accepted.GrantDigest != sha256.Sum256(p.grant) || accepted.PolicyHash != [32]byte(info.Intent.PolicyHash) || accepted.Transport != "tcp" || accepted.Port != info.Intent.Port {
		return nil, resolution.ErrRouteBinding
	}
	return channel.OpenFixtureStream(ctx)
}

func fixtureTLS(t *testing.T, r io.Reader) wirepeer.Readiness {
	t.Helper()
	var cfg struct {
		Endpoint string
		Material [][]byte
	}
	if err := json.NewDecoder(io.LimitReader(r, 32768)).Decode(&cfg); err != nil || len(cfg.Material) != 3 {
		t.Fatal("invalid fixture PKI")
	}
	expected := "127.0.0.1"
	if os.Getenv("NBSR_STAGE6_PAIR") == "vm" {
		expected = "10.77.0.1"
	}
	addr, err := netip.ParseAddrPort(cfg.Endpoint)
	if err != nil || addr.Addr() != netip.MustParseAddr(expected) || addr.Port() < 1024 {
		t.Fatal("invalid fixture endpoint")
	}
	dir := t.TempDir()
	path := func(i int) string {
		name := filepath.Join(dir, fmt.Sprint(i))
		if err := os.WriteFile(name, cfg.Material[i], 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	return wirepeer.Readiness{ALPN: wirepeer.ALPN, Endpoint: cfg.Endpoint, ServerName: "destination.edge", CADER: path(0), ClientCertDER: path(1), ClientKeyDER: path(2), TLSVersion: "1.3", QUICVersion: "v1"}
}

// Only the separate stage11_quic test build installs this one-shot ingress.
var stage11Isolated bool
var stage11Ingress func(*testing.T, context.Context) (io.ReadWriter, func() error)

func TestStage6PairRelay(t *testing.T) {
	if mode := os.Getenv("NBSR_STAGE6_PAIR"); mode != "vm" && mode != "local" {
		t.Skip("explicit internal Linux fixture only")
	}
	if os.Getenv("NBSR_STAGE6_INITIAL") != "development" {
		t.Fatal("explicit development enrollment required")
	}
	var edge io.ReadWriter
	var finishIngress func() error
	if stage11Ingress != nil {
		ingressCtx, cancelIngress := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancelIngress()
		edge, finishIngress = stage11Ingress(t, ingressCtx)
		if stage11Isolated {
			fmt.Println("S11_INGRESS isolated=true quic=true pop=true port=8443")
		} else {
			fmt.Println("S11_INGRESS child=true quic=true pop=true port=8443")
		}
	}
	binding, intent, wire, now, restartWithoutOperator := authority.Stage6HTTPFixture(t)
	result, err := resolution.NewResult(resolution.ResultInput{PresentationName: "service.example", ServiceIdentity: intent.ServiceIdentity, Intent: intent, RecordExpiresAt: intent.ExpiresAt}, now)
	if err != nil {
		t.Fatal(err)
	}
	store, err := corestate.NewStore(corestate.Limits{MaxGenerations: 1, MaxMappings: 1, MaxServices: 1, MaxStreams: 1,
		MaxMappingBytes: 32768, MaxServiceBytes: 4096, MaxStreamBytes: 4096, MaxServiceIdentityBytes: 128,
		MaxPolicyContextBytes: 128, MaxCanonicalNameBytes: 253, MaxRouteIntentBytes: 4096, MaxTargetEdgeBytes: 1024}, fixtureClock(now), nil)
	if err != nil {
		t.Fatal(err)
	}
	substituted := result.MappingSpec("stage6-local-fixture")
	substituted.RouteIntent.PolicyHash[0] ^= 1
	bad, err := store.AddMapping(substituted)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.MustParseAddrPort("127.0.0.1:0")
	limits := proxy.ServerLimits{MaxConnections: 1, MaxRequestBytes: 4096, HandshakeTimeout: 7 * time.Second}
	if wrong, err := proxy.ListenService(addr, store, bad.ID, binding, &fixtureQUIC{}, limits); !errors.Is(err, proxy.ErrUnresolvedTarget) {
		if wrong != nil {
			wrong.Close()
		}
		t.Fatalf("substituted policy: %v", err)
	}
	if err := store.RemoveMapping(bad.ID); err != nil {
		t.Fatal(err)
	}
	mapping, err := store.AddMapping(result.MappingSpec("stage6-local-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pipe := &fixtureQUIC{grant: wire, now: now, ready: fixtureTLS(t, os.Stdin)}
	server, err := proxy.ListenService(addr, store, mapping.ID, binding, pipe, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	defer func() {
		if pipe.peer != nil {
			pipe.peer.Close()
		}
	}()
	conn, err := net.DialTimeout("tcp", server.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(time.Now().Add(9 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const connect = "CONNECT service.example:8443 HTTP/1.1\r\n\r\n"
	const request = "GET / HTTP/1.1\r\nHost: service.example:8443\r\n\r\n"
	const accepted = "HTTP/1.1 200 Connection Established\r\n\r\n"
	response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
	label := os.Getenv("NBSR_STAGE6_MATRIX")
	switch label {
	case "", "allow":
	case "controller", "normal", "emergency":
		response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
	default:
		t.Fatal("unknown matrix case")
	}
	send := func(payload string) error {
		if edge == nil {
			_, err := io.WriteString(conn, payload)
			return err
		}
		raw := make([]byte, len(payload))
		if _, err := io.ReadFull(edge, raw); err != nil || string(raw) != payload {
			return errors.New("incorrect child request")
		}
		_, err := conn.Write(raw)
		return err
	}
	if err = send(connect); err != nil {
		t.Fatal(err)
	}
	flow, stream, err := server.AcceptRoute(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer flow.Downstream.Close()
	defer stream.Close()
	readExact := func(want string) {
		b := make([]byte, len(want))
		if _, err := io.ReadFull(conn, b); err != nil || string(b) != want {
			t.Fatal("unexpected proxy response", err)
		}
		if edge != nil {
			if _, err := edge.Write(b); err != nil {
				t.Fatal(err)
			}
		}
	}
	readExact(accepted)
	if err = send(request); err != nil {
		t.Fatal(err)
	}
	if _, err = io.CopyN(stream, flow.Downstream, int64(len(request))); err != nil {
		t.Fatal(err)
	}
	if err = stream.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = io.CopyN(flow.Downstream, stream, int64(len(response))); err != nil {
		t.Fatal(err)
	}
	readExact(response)
	if edge != nil {
		if err = finishIngress(); err != nil {
			t.Fatal(err)
		}
		if stage11Isolated {
			fmt.Println("S11_CHILD response_verified=true isolated=true")
		} else {
			fmt.Println("S11_CHILD response_verified=true reaped=true")
		}
	}
	var extra [1]byte
	if n, err := stream.Read(extra[:]); n != 0 || err != io.EOF {
		t.Fatal("missing exact response FIN")
	}
	// Keep QUIC alive until the gateway confirms its send ACK and release.
	var receipt [len("S6_QUIC_RELEASED\n")]byte
	if _, err := io.ReadFull(os.Stdin, receipt[:]); err != nil || string(receipt[:]) != "S6_QUIC_RELEASED\n" {
		t.Fatal("gateway release missing")
	}
	if err = errors.Join(flow.Downstream.Close(), store.RemoveMapping(mapping.ID)); err != nil {
		t.Fatal(err)
	}
	local, remote, ok := strings.Cut(pipe.peer.FixtureIdentity(), "->")
	localAddr, err := netip.ParseAddrPort(local)
	if !ok || err != nil || remote != pipe.ready.Endpoint || localAddr.Port() == 0 {
		t.Fatal("unexpected QUIC peer")
	}
	if err = pipe.peer.Close(); err != nil {
		t.Fatal(err)
	}
	pipe.peer = nil
	if err = server.Close(); err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err = probe.Close(); err != nil {
		t.Fatal(err)
	}
	restartWithoutOperator()
	if label != "" {
		fmt.Printf("S7_CLIENT status=%s mode=%s\n", response[9:12], label)
	}
	fmt.Printf("S6_CLIENT_PASS restart_denied=true port=8443 udp=%d proxy=%d\n", localAddr.Port(), server.Addr().(*net.TCPAddr).Port)
}
