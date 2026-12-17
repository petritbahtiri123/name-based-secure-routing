//go:build connector_development && stage6_quic && stage11_quic

// One-use development client -> source.edge fixture. Never compiled into production.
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
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"nbsr.local/interop/nbsr-go-peer/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
	"nbsr.local/interop/nbsr-go-peer/internal/core"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

const ingressName = "source.edge"
const clientName = "workload.edge"
const serviceName = "service.example"

var errIngress = errors.New("stage11 ingress rejected")

const fixtureRevokedCode quic.ApplicationErrorCode = 0x5352

var errFixtureRevoked = errors.New("stage11 fixture grant revoked")

// Commission just one service and one workload for this fixture. The authority
// pins the exact issued bytes at A, independently of what arrives on the wire.
type ingressPolicy struct {
	now           uint64
	issuer, proof ed25519.PublicKey
	digest        [32]byte
	scope         *ingressRouteScope
}

type ingressRouteScope struct {
	sourceOperator, sourceEdge, destinationOperator, destinationEdge, service, issuerKID string
	port                                                                                 uint64
}

func (p ingressPolicy) routeScope() ingressRouteScope {
	if p.scope != nil {
		return *p.scope
	}
	return ingressRouteScope{"workload.operator", clientName, "source.operator", ingressName, serviceName, "stage11-fixture", 8443}
}

func randomFixtureID() (id [16]byte) { rand.Read(id[:]); return }

func issueIngress(now uint64, proof ed25519.PublicKey) (ingressPolicy, []byte, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return ingressPolicy{}, nil, err
	}
	route, lease, nonce := randomFixtureID(), randomFixtureID(), randomFixtureID()
	payload, err := cbor.Encode(map[uint64]any{
		0: 1, 1: route[:], 2: sha256Bytes([]byte(serviceName)), 3: serviceName,
		4: "workload.operator", 5: clientName, 6: "source.operator", 7: []any{ingressName},
		8: []any{"tcp"}, 9: []any{8443}, 10: sha256Bytes(proof), 11: now, 12: now + 60,
		13: lease[:], 14: 42, 15: sha256Bytes([]byte("stage11-ingress-policy")), 16: nonce[:],
	})
	if err != nil {
		return ingressPolicy{}, nil, err
	}
	header, err := cbor.Encode(map[uint64]any{1: -8, 4: []byte("stage11-fixture")})
	if err != nil {
		return ingressPolicy{}, nil, err
	}
	input, err := cbor.Encode([]any{"Signature1", header, []byte{}, payload})
	if err != nil {
		return ingressPolicy{}, nil, err
	}
	body, err := cbor.Encode([]any{header, map[uint64]any{}, payload, ed25519.Sign(key, input)})
	if err != nil {
		return ingressPolicy{}, nil, err
	}
	wire := append([]byte{0xd2}, body...)
	return ingressPolicy{now: now, issuer: pub, proof: proof, digest: sha256.Sum256(wire)}, wire, nil
}

func (p ingressPolicy) verify(hello, open Envelope, nonce []byte) (Envelope, error) {
	scope := p.routeScope()
	b := open.Body
	if open.MessageType != RouteOpen || open.Sequence != 2 || open.SessionID != hello.SessionID ||
		open.RequestID == hello.RequestID || open.RequestID == ([16]byte{}) || b[0] != uint64(1) ||
		!bytes.Equal(bytesValue(b[3]), nonce) || b[4] != "tcp" || b[5] != scope.port || b[6] != p.now {
		return Envelope{}, errIngress
	}
	wire := bytesValue(b[2])
	grant, err := authority.VerifyRouteGrant(wire, p.issuer, []byte(scope.issuerKID), p.now)
	if err != nil || grant.Digest != p.digest || p.now >= grant.ExpiresAt ||
		grant.ClientSessionKeyThumbprint != sha256.Sum256(p.proof) || grant.ServiceID != scope.service ||
		len(grant.DestinationEdges) != 1 || grant.DestinationEdges[0] != scope.destinationEdge ||
		len(grant.AllowedPorts) != 1 || grant.AllowedPorts[0] != scope.port {
		return Envelope{}, errIngress
	}
	transcript, err := cbor.Encode([]any{"NBSR-ROUTE-OPEN-v2", uint64(2), open.SessionID[:], open.RequestID[:], b[1],
		grant.RouteID[:], grant.ServiceID, scope.destinationEdge, nonce, b[4], b[5], grant.Digest[:], p.now})
	if err != nil || !ed25519.Verify(p.proof, transcript, bytesValue(b[7])) {
		return Envelope{}, errIngress
	}
	return Envelope{ProtocolVersion: 2, MessageType: RouteAccept, RequestID: open.RequestID, SessionID: open.SessionID, Sequence: 2,
		Body: map[uint64]any{0: uint64(1), 1: b[1], 2: grant.RouteID[:], 3: grant.Digest[:], 4: p.now}}, nil
}

func readIngress(s io.Reader) (Envelope, error) {
	var prefix bytes.Buffer
	n, err := quicvarint.Read(quicvarint.NewReader(io.TeeReader(s, &prefix)))
	if err != nil || n == 0 || n > 65536 || prefix.Len() != quicvarint.Len(n) {
		return Envelope{}, errIngress
	}
	raw := make([]byte, n)
	if _, err = io.ReadFull(s, raw); err != nil {
		return Envelope{}, err
	}
	return core.DecodeEnvelope(raw)
}
func writeIngress(s io.Writer, e Envelope) error {
	raw, err := core.EncodeEnvelope(e)
	if err != nil {
		return err
	}
	frame, err := core.EncodeControlFrame(raw)
	if err != nil {
		return err
	}
	_, err = s.Write(frame)
	return err
}

func (p ingressPolicy) accept(ctx context.Context, c *quic.Conn) (*quic.Stream, error) {
	return p.acceptBound(ctx, c, nil)
}

func (p ingressPolicy) acceptBound(ctx context.Context, c *quic.Conn, bound *[16]byte) (*quic.Stream, error) {
	return p.acceptBoundGate(ctx, c, bound, nil)
}

// Optional admission gate receives an already verified grant, before ROUTE_ACCEPT.
func (p ingressPolicy) acceptBoundGate(ctx context.Context, c *quic.Conn, bound *[16]byte, denied func(Envelope) bool) (*quic.Stream, error) {
	scope := p.routeScope()
	ctrl, err := c.AcceptStream(ctx)
	if err != nil || ctrl.StreamID() != 0 {
		return nil, errIngress
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, errIngress
	}
	if err = ctrl.SetDeadline(deadline); err != nil {
		return nil, err
	}
	h, err := readIngress(ctrl)
	if err != nil || h.MessageType != ClientHello || h.Sequence != 1 || h.SessionID == ([16]byte{}) || h.RequestID == ([16]byte{}) ||
		h.Body[1] != scope.sourceOperator || h.Body[2] != scope.sourceEdge || h.Body[3] != scope.destinationOperator ||
		h.Body[4] != scope.destinationEdge || !bytes.Equal(bytesValue(h.Body[6]), p.proof) || h.Body[7] != p.now {
		return nil, errIngress
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	if err = writeIngress(ctrl, Envelope{ProtocolVersion: 2, MessageType: EdgeHello, RequestID: h.RequestID, SessionID: h.SessionID, Sequence: 1,
		Body: map[uint64]any{0: uint64(1), 1: scope.sourceEdge, 2: scope.destinationEdge, 3: h.Body[5], 4: nonce, 5: sha256Bytes(p.proof), 6: p.now}}); err != nil {
		return nil, err
	}
	open, err := readIngress(ctrl)
	if err != nil {
		return nil, err
	}
	reply, err := p.verify(h, open, nonce)
	if err != nil {
		return nil, err
	}
	if denied != nil && denied(reply) {
		return nil, errFixtureRevoked
	}
	if err = writeIngress(ctrl, reply); err != nil {
		return nil, err
	}
	stream, err := c.AcceptStream(ctx)
	if err != nil || stream.StreamID() != 4 {
		return nil, errIngress
	}
	if err = stream.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if len(bytesValue(open.Body[1])) != 16 {
		return nil, errIngress
	}
	channel := [16]byte(bytesValue(open.Body[1]))
	if bound != nil {
		*bound = channel
	}
	want, err := streamcredit.EncodePreface(channel, 1, 1, 0, 4)
	if err != nil {
		return nil, err
	}
	got := make([]byte, len(want))
	if _, err = io.ReadFull(stream, got); err != nil || !bytes.Equal(got, want) {
		return nil, errIngress
	}
	_, err = stream.Write([]byte{0})
	return stream, err
}

func fixtureLeaf(name string, usage x509.ExtKeyUsage) (tls.Certificate, error) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err = x509.ParseCertificate(raw)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}, err
}

// Only public material crosses the bootstrap pipes. The workload generates
// its own TLS and proof keys and checks the response in its own process.
type workloadHello struct {
	PID         int
	Leaf, Proof []byte
}
type admission struct {
	Address               string
	Server, Issuer, Grant []byte
	Epoch                 uint64
	Denied                bool
}

const FixtureConnect = "CONNECT service.example:8443 HTTP/1.1\r\n\r\n"
const FixtureRequest = "GET / HTTP/1.1\r\nHost: service.example:8443\r\n\r\n"
const FixtureAccepted = "HTTP/1.1 200 Connection Established\r\n\r\n"
const FixtureOK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
const FixtureDenied = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"

func RunFixtureWorkload(ctx context.Context, dir string) error {
	return runWorkload(ctx, dir, "127.0.0.1")
}

func runWorkload(ctx context.Context, dir, address string) error {
	return workloadExchange(ctx, dir, address, nil)
}

type fixtureExchange func(*ServiceChannel, *quic.Stream, func() ([16]byte, error)) error

func workloadExchange(ctx context.Context, dir, address string, exchange fixtureExchange) error {
	deadline, ok := ctx.Deadline()
	if !ok || os.Getenv("NBSR_S11_WORKLOAD") != "fixture" {
		return errIngress
	}
	client, err := fixtureLeaf(clientName, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err = json.NewEncoder(os.Stdout).Encode(workloadHello{os.Getpid(), client.Leaf.Raw, pub}); err != nil {
		return err
	}
	var cfg admission
	if err = json.NewDecoder(io.LimitReader(os.Stdin, 16384)).Decode(&cfg); err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(cfg.Address)
	if err != nil || addr.Addr() != netip.MustParseAddr(address) || addr.Port() < 1024 || len(cfg.Issuer) != 32 || cfg.Epoch == 0 {
		return errIngress
	}
	now, wire := cfg.Epoch, cfg.Grant
	grant, err := authority.VerifyRouteGrant(wire, cfg.Issuer, []byte("stage11-fixture"), now)
	if err != nil || grant.ServiceID != serviceName || grant.ClientSessionKeyThumbprint != sha256.Sum256(pub) ||
		len(grant.AllowedPorts) != 1 || grant.AllowedPorts[0] != 8443 || len(grant.DestinationEdges) != 1 || grant.DestinationEdges[0] != ingressName || now >= grant.ExpiresAt {
		return errIngress
	}
	private, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		return err
	}
	ready := Readiness{Endpoint: cfg.Address, ServerName: ingressName, ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion,
		CADER: filepath.Join(dir, "ca"), ClientCertDER: filepath.Join(dir, "leaf"), ClientKeyDER: filepath.Join(dir, "key")}
	for path, raw := range map[string][]byte{ready.CADER: cfg.Server, ready.ClientCertDER: client.Leaf.Raw, ready.ClientKeyDER: private} {
		if err = os.WriteFile(path, raw, 0600); err != nil {
			return err
		}
	}
	hello := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: "workload.operator",
		SourceEdge: clientName, DestinationOperator: "source.operator", DestinationEdge: ingressName, ProofPublicKey: [32]byte(pub), NowUnix: now}
	rand.Read(hello.ClientNonce[:])
	reconnect := func() ([16]byte, error) {
		fresh := hello
		fresh.SessionID, fresh.HelloRequestID = randomFixtureID(), randomFixtureID()
		if _, e := rand.Read(fresh.ClientNonce[:]); e != nil {
			return [16]byte{}, e
		}
		if fresh.SessionID == hello.SessionID {
			return [16]byte{}, errIngress
		}
		peer, e := DialTransportSession(ctx, ready, fresh)
		if e != nil {
			return [16]byte{}, e
		}
		defer peer.Close()
		_, _, e = peer.OpenServiceChannel(ctx, ServiceChannelConfig{
			RequestID: randomFixtureID(), ChannelID: randomFixtureID(),
			ExactRouteGrant: wire, IssuerPublicKey: [32]byte(cfg.Issuer), IssuerKID: []byte("stage11-fixture"), OpenedAt: now,
			SignProof: func(_ context.Context, raw []byte) ([]byte, error) { return ed25519.Sign(key, raw), nil },
		})
		var reject *quic.ApplicationError
		if !errors.As(e, &reject) || !reject.Remote || reject.ErrorCode != fixtureRevokedCode {
			return [16]byte{}, errIngress
		}
		return fresh.SessionID, nil
	}
	peer, err := DialTransportSession(ctx, ready, hello)
	var stream ApplicationStream
	if err == nil {
		defer peer.Close()
		var channel *ServiceChannel
		channel, _, err = peer.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(),
			ExactRouteGrant: wire, IssuerPublicKey: [32]byte(cfg.Issuer), IssuerKID: []byte("stage11-fixture"), OpenedAt: now,
			SignProof: func(ctx context.Context, raw []byte) ([]byte, error) { return ed25519.Sign(key, raw), ctx.Err() }})
		if err == nil {
			stream, err = channel.OpenFixtureStream(ctx)
		}
		if err == nil {
			err = stream.(*quic.Stream).SetDeadline(deadline)
			if err == nil && exchange != nil {
				return exchange(channel, stream.(*quic.Stream), reconnect)
			}
		}
	}

	if err != nil {
		return err
	}
	expected := FixtureOK
	if cfg.Denied {
		expected = FixtureDenied
	}
	for _, exchange := range [][2]string{{FixtureConnect, FixtureAccepted}, {FixtureRequest, expected}} {
		if _, err = io.WriteString(stream, exchange[0]); err != nil {
			return err
		}
		b := make([]byte, len(exchange[1]))
		if _, err = io.ReadFull(stream, b); err != nil || string(b) != exchange[1] {
			return errIngress
		}
	}
	return stream.Close()
}

// A runs in the parent. A successful return from Finish requires an exact
// child test result, successful wait and listener shutdown.
type FixtureIngress struct {
	// Public fingerprints for the two-ingress diagnostic only.
	leafHash, proofHash, grantHash [32]byte

	Edge     *quic.Stream
	listener *quic.Listener
	proc     *exec.Cmd
	output   *json.Decoder
	stdout   io.ReadCloser
	cancel   context.CancelFunc
	pid      int
}

func (f *FixtureIngress) Close() error {
	if f.proc == nil {
		return f.listener.Close()
	}
	f.cancel()
	if f.proc.ProcessState == nil {
		_ = f.proc.Wait()
	}
	return f.listener.Close()
}
func (f *FixtureIngress) Finish() error {
	if f.proc == nil {
		return errIngress
	}
	tail, err := io.ReadAll(io.LimitReader(io.MultiReader(f.output.Buffered(), f.stdout), 64))
	wait := f.proc.Wait()
	if err != nil || wait != nil || string(tail) != "\nPASS\n" || f.proc.ProcessState.Pid() != f.pid {
		return errIngress
	}
	return nil
}

func OpenFixtureIngress(ctx context.Context, dir string, now uint64, denied bool) (*FixtureIngress, error) {
	return openFixtureIngress(ctx, dir, now, denied, issueIngress)
}

type fixtureIssuer func(uint64, ed25519.PublicKey) (ingressPolicy, []byte, error)

func openFixtureIngress(ctx context.Context, dir string, now uint64, denied bool, issue fixtureIssuer) (*FixtureIngress, error) {
	if _, ok := ctx.Deadline(); !ok || now == 0 {
		return nil, errIngress
	}
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestStage11ClientWorker$", "-test.count=1", "-test.timeout=14s")
	cmd.Env = []string{"NBSR_S11_WORKLOAD=fixture", "TMPDIR=" + dir, "TEMP=" + dir, "TMP=" + dir}
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			cancel()
			_ = cmd.Wait()
		}
	}()
	dec := json.NewDecoder(io.LimitReader(out, 8192))
	var h workloadHello
	if err = dec.Decode(&h); err != nil || h.PID != cmd.Process.Pid || h.PID == os.Getpid() || len(h.Proof) != 32 {
		return nil, errIngress
	}
	pair, err := serveFixtureWorkload(ctx, server, h, in, "127.0.0.1:0", now, denied, issue)
	if err != nil {
		return nil, err
	}
	pair.proc, pair.output, pair.stdout, pair.cancel, pair.pid = cmd, dec, out, cancel, h.PID
	success = true
	return pair, nil
}

func serveWorkload(ctx context.Context, server tls.Certificate, h workloadHello, in io.Writer, bind string, now uint64, denied bool) (*FixtureIngress, error) {
	return serveFixtureWorkload(ctx, server, h, in, bind, now, denied, issueIngress)
}

func serveFixtureWorkload(ctx context.Context, server tls.Certificate, h workloadHello, in io.Writer, bind string, now uint64, denied bool, issue fixtureIssuer) (*FixtureIngress, error) {
	success := false
	leaf, err := x509.ParseCertificate(h.Leaf)
	if err != nil || leaf.VerifyHostname(clientName) != nil {
		return nil, errIngress
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true}
	policy, wire, err := issue(now, h.Proof)
	if err != nil {
		return nil, err
	}
	listener, err := quic.ListenAddr(bind, cfg, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 2, MaxIncomingUniStreams: -1})
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			_ = listener.Close()
		}
	}()
	if err = json.NewEncoder(in).Encode(admission{listener.Addr().String(), server.Leaf.Raw, policy.issuer, wire, policy.now, denied}); err != nil {
		return nil, err
	}
	conn, err := listener.Accept(ctx)
	if err != nil {
		return nil, err
	}
	state := conn.ConnectionState()
	if state.Used0RTT || state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.PeerCertificates) != 1 || !state.TLS.PeerCertificates[0].Equal(leaf) {
		return nil, errIngress
	}
	edge, err := policy.accept(ctx, conn)
	if err != nil {
		return nil, err
	}
	success = true
	return &FixtureIngress{Edge: edge, listener: listener,
		leafHash: sha256.Sum256(h.Leaf), proofHash: sha256.Sum256(h.Proof), grantHash: policy.digest}, nil
}
