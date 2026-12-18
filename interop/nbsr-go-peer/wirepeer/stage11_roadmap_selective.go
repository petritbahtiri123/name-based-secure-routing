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
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
)

type RoadmapSelectiveEvidence struct {
	Target    [32]byte
	Decision  [16]byte
	ARequests int32
	BRequests int32
}

type roadmapEndpoint struct {
	listener *quic.Listener
	scope    ingressRouteScope
	ready    Readiness
	policy   ingressPolicy
	wire     []byte
	proof    ed25519.PrivateKey
	cert     *x509.Certificate
}

func newRoadmapEndpoint(dir string, policy ingressPolicy, wire []byte, proof ed25519.PrivateKey, keepAlive time.Duration) (*roadmapEndpoint, error) {
	scope := policy.routeScope()
	leaf, err := fixtureLeaf(scope.destinationEdge, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	client, err := fixtureLeaf(scope.sourceEdge, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(client.Leaf)
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		return nil, err
	}
	if err = os.Mkdir(dir, 0700); err != nil {
		return nil, err
	}
	ready := Readiness{ServerName: scope.destinationEdge, ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion,
		CADER: filepath.Join(dir, "root.der"), ClientCertDER: filepath.Join(dir, "leaf.der"), ClientKeyDER: filepath.Join(dir, "key.der")}
	for path, raw := range map[string][]byte{ready.CADER: leaf.Leaf.Raw, ready.ClientCertDER: client.Leaf.Raw, ready.ClientKeyDER: key} {
		if err = os.WriteFile(path, raw, 0600); err != nil {
			return nil, err
		}
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		Certificates: []tls.Certificate{leaf}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true},
		&quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 2, MaxIncomingUniStreams: -1, KeepAlivePeriod: keepAlive})
	if err != nil {
		return nil, err
	}
	ready.Endpoint = listener.Addr().String()
	return &roadmapEndpoint{listener, scope, ready, policy, wire, proof, client.Leaf}, nil
}
func (r *roadmapEndpoint) admit(ctx context.Context, deny func(Envelope) bool) (*quic.Conn, *quic.Stream, error) {
	conn, err := r.listener.Accept(ctx)
	if err != nil {
		return nil, nil, err
	}
	state := conn.ConnectionState()
	if state.Used0RTT || state.TLS.DidResume || state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.PeerCertificates) != 1 || !state.TLS.PeerCertificates[0].Equal(r.cert) {
		conn.CloseWithError(0, "")
		return nil, nil, errIngress
	}
	stream, err := r.policy.acceptBoundGate(ctx, conn, nil, deny)
	return conn, stream, err
}
func (r *roadmapEndpoint) dial(ctx context.Context) (*TransportSession, *ServiceChannel, error) {
	h := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(),
		SourceOperator: r.scope.sourceOperator, SourceEdge: r.scope.sourceEdge, DestinationOperator: r.scope.destinationOperator,
		DestinationEdge: r.scope.destinationEdge, ProofPublicKey: [32]byte(r.policy.proof), NowUnix: r.policy.now}
	if _, err := rand.Read(h.ClientNonce[:]); err != nil {
		return nil, nil, err
	}
	peer, err := DialTransportSession(ctx, r.ready, h)
	if err != nil {
		return nil, nil, err
	}
	ch, bind, err := peer.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(),
		ExactRouteGrant: r.wire, IssuerPublicKey: [32]byte(r.policy.issuer), IssuerKID: []byte(r.scope.issuerKID), OpenedAt: r.policy.now,
		SignProof: func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(r.proof, b), nil }})
	if err != nil {
		peer.Close()
		return nil, nil, err
	}
	if bind.GrantDigest != r.policy.digest {
		peer.Close()
		return nil, nil, errIngress
	}
	return peer, ch, nil
}

// RoadmapFixtureSelective uses the existing signed fixture decision verifier
// in a bounded lab. A is the enrollment-issued grant; B is an independent
// signed control. This is not the production revocation implementation.
func RoadmapFixtureSelective(ctx context.Context, dir string, now uint64, aWire, bWire []byte, aDigest [32]byte,
	issuer ed25519.PublicKey, aProof, bProof ed25519.PrivateKey) (RoadmapSelectiveEvidence, error) {
	return RoadmapFixtureSelectiveOnLoopback(ctx, dir, now, aWire, bWire, aDigest, issuer, aProof, bProof, "0")
}

// RoadmapFixtureSelectiveOnLoopback owns the entire mock origin. It must never
// attach to a deployed application or publish an origin address.
func RoadmapFixtureSelectiveOnLoopback(ctx context.Context, dir string, now uint64, aWire, bWire []byte, aDigest [32]byte,
	issuer ed25519.PublicKey, aProof, bProof ed25519.PrivateKey, port string) (RoadmapSelectiveEvidence, error) {
	return RoadmapFixtureSelectiveWithOperator(ctx, dir, now, aWire, bWire, aDigest, issuer, aProof, bProof, port, nil)
}

// RoadmapFixtureSelectiveWithOperator may wait for an explicit local fixture
// decision once both clients have reached the owned mock origin. The callback
// sees only the selected grant digest and counts; the signer stays local.
func RoadmapFixtureSelectiveWithOperator(ctx context.Context, dir string, now uint64, aWire, bWire []byte, aDigest [32]byte,
	issuer ed25519.PublicKey, aProof, bProof ed25519.PrivateKey, port string,
	operator func(context.Context, [32]byte, int32, int32) error) (RoadmapSelectiveEvidence, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	zero := RoadmapSelectiveEvidence{}
	if port != "0" && port != "18761" && port != "18762" {
		return zero, errIngress
	}
	bDigest := sha256.Sum256(bWire)
	if sha256.Sum256(aWire) != aDigest || aDigest == bDigest || len(aProof) != 64 || len(bProof) != 64 {
		return zero, errIngress
	}
	aPub, bPub := aProof.Public().(ed25519.PublicKey), bProof.Public().(ed25519.PublicKey)
	if bytes.Equal(aPub, bPub) {
		return zero, errIngress
	}
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	// The operator can pause longer than QUIC's 30s idle timeout. Transport
	// keepalive carries no app traffic and applies only to this loopback lab.
	// It does not extend grant lifetimes or the context's decision deadline.
	var keepAlive time.Duration
	if operator != nil {
		keepAlive = 10 * time.Second
	}
	a, err := newRoadmapEndpoint(filepath.Join(dir, "a"), ingressPolicy{now: now, issuer: issuer, proof: aPub, digest: aDigest, scope: &scope}, aWire, aProof, keepAlive)
	if err != nil {
		return zero, err
	}
	defer a.listener.Close()
	b, err := newRoadmapEndpoint(filepath.Join(dir, "b"), ingressPolicy{now: now, issuer: issuer, proof: bPub, digest: bDigest, scope: &scope}, bWire, bProof, keepAlive)
	if err != nil {
		return zero, err
	}
	defer b.listener.Close()
	key, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return zero, err
	}
	decision := labDecision{ID: randomFixtureID(), Generation: 1, Mode: 2}
	var aHits, bHits atomic.Int32
	listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
	if err != nil {
		return zero, err
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			aHits.Add(1)
		case "/b":
			bHits.Add(1)
		default:
			w.WriteHeader(400)
			return
		}
		_, _ = io.WriteString(w, "OK")
	})
	app := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
	app.Start()
	defer app.Close()
	round := func(s *quic.Stream, path string) error {
		var mark [1]byte
		if _, err := io.ReadFull(s, mark[:]); err != nil {
			return err
		}
		if mark[0] != 1 {
			return errIngress
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, app.URL+path, nil)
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
		_, err = s.Write(body)
		return err
	}
	ar, br := make(chan error, 1), make(chan error, 1)
	revoke := make(chan struct{})
	go func() {
		ar <- func() error {
			conn, s, err := a.admit(ctx, nil)
			if conn != nil {
				defer conn.CloseWithError(0, "")
			}
			if err != nil {
				return err
			}
			if err := round(s, "/a"); err != nil {
				return err
			}
			select {
			case <-revoke:
			case <-ctx.Done():
				return ctx.Err()
			}
			if err := verifyFixtureDecision(key, aDigest, now, 0, decision); err != nil {
				return err
			}
			s.CancelRead(0x534c)
			s.CancelWrite(0x534c)
			newConn, opened, err := a.admit(ctx, func(bound Envelope) bool { return bytes.Equal(bytesValue(bound.Body[3]), aDigest[:]) })
			if newConn == nil {
				return errIngress
			}
			defer newConn.CloseWithError(0, "")
			if opened != nil || !errors.Is(err, errFixtureRevoked) {
				return errIngress
			}
			return newConn.CloseWithError(fixtureRevokedCode, "fixture grant revoked")
		}()
	}()
	go func() {
		br <- func() error {
			conn, s, err := b.admit(ctx, nil)
			if conn != nil {
				defer conn.CloseWithError(0, "")
			}
			if err != nil {
				return err
			}
			if err = round(s, "/b"); err != nil {
				return err
			}
			if err = round(s, "/b"); err != nil {
				return err
			}
			var ack [1]byte
			if _, err = io.ReadFull(s, ack[:]); err != nil {
				return err
			}
			if ack[0] != 2 {
				return errIngress
			}
			return nil
		}()
	}()
	open := func(r *roadmapEndpoint) (*TransportSession, ApplicationStream, error) {
		peer, ch, err := r.dial(ctx)
		if err != nil {
			return nil, nil, err
		}
		stream, err := ch.OpenFixtureStream(ctx)
		if err != nil {
			peer.Close()
			return nil, nil, err
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			peer.Close()
			return nil, nil, errIngress
		}
		if err = stream.(*quic.Stream).SetDeadline(deadline); err != nil {
			peer.Close()
			return nil, nil, err
		}
		return peer, stream, nil
	}
	ask := func(s ApplicationStream) error {
		if _, err := s.Write([]byte{1}); err != nil {
			return err
		}
		var body [2]byte
		if _, err := io.ReadFull(s, body[:]); err != nil {
			return err
		}
		if string(body[:]) != "OK" {
			return errIngress
		}
		return nil
	}
	ap, as, err := open(a)
	if err != nil {
		return zero, err
	}
	defer ap.Close()
	bp, bs, err := open(b)
	if err != nil {
		return zero, err
	}
	defer bp.Close()
	if err = ask(as); err != nil {
		return zero, err
	}
	if err = ask(bs); err != nil {
		return zero, err
	}
	if aHits.Load() != 1 || bHits.Load() != 1 {
		return zero, errIngress
	}
	if operator != nil {
		if err = operator(ctx, aDigest, aHits.Load(), bHits.Load()); err != nil {
			return zero, err
		}
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	payload, err := fixtureDecisionPayload(aDigest, now, decision)
	if err != nil {
		return zero, err
	}
	decision.Signature = ed25519.Sign(signer, append([]byte(domain), payload...))
	if verifyFixtureDecision(key, bDigest, now, 0, decision) == nil {
		return zero, errIngress
	}
	close(revoke)
	var one [1]byte
	n, err := as.Read(one[:])
	var reset *quic.StreamError
	if n != 0 || !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != 0x534c {
		return zero, errIngress
	}
	again, _, err := a.dial(ctx)
	if again != nil {
		again.Close()
	}
	var denied *quic.ApplicationError
	if !errors.As(err, &denied) || !denied.Remote || denied.ErrorCode != fixtureRevokedCode {
		return zero, errIngress
	}
	if err = ask(bs); err != nil {
		return zero, err
	}
	if _, err = bs.Write([]byte{2}); err != nil {
		return zero, err
	}
	for _, done := range []chan error{ar, br} {
		select {
		case err = <-done:
			if err != nil {
				return zero, err
			}
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	if aHits.Load() != 1 || bHits.Load() != 2 {
		return zero, errIngress
	}
	return RoadmapSelectiveEvidence{Target: aDigest, Decision: decision.ID, ARequests: aHits.Load(), BRequests: bHits.Load()}, nil
}
