//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

// Single-use lab only. One serialized owner per verified grant. Core
// Revocation.mode is 1/2, never cast from federation EnforcementMode.
type labOwner struct {
	hop        *relayHop
	label      string
	policy     ingressPolicy
	channel    [16]byte
	conn       *quic.Conn
	stream     *quic.Stream
	backend    net.Conn
	finished   chan error
	denied     bool
	generation uint64
}

const resetCode quic.StreamErrorCode = 0x534c
const synthetic = "10.203.18.3:9081"

type selectivePlacement struct{ bind, dial, origin string }

func selectiveHomePlacement(mode, bind, dial, origin string) (selectivePlacement, error) {
	if mode == "" && bind == "" && dial == "" && origin == "" {
		return selectivePlacement{containerA + ":0", containerA, synthetic}, nil
	}
	b, be := netip.ParseAddrPort(bind)
	d, de := netip.ParseAddrPort(dial)
	o, oe := netip.ParseAddrPort(origin)
	if mode != "private-dnat" || be != nil || de != nil || oe != nil ||
		!b.Addr().Is4() || !d.Addr().Is4() || !b.Addr().IsPrivate() || !d.Addr().IsPrivate() ||
		b.Addr() == d.Addr() || b.Port() < 1024 || b.Port() != d.Port() ||
		o.Addr() != netip.MustParseAddr("127.0.0.1") || o.Port() < 1024 {
		return selectivePlacement{}, errIngress
	}
	return selectivePlacement{b.String(), d.Addr().String(), o.String()}, nil
}

func selectivePlacementFromEnv() (selectivePlacement, error) {
	mode := os.Getenv("S11_HOME_MODE")
	if mode != "" && (os.Getenv("S11_HOPS") != "" || os.Getenv("S11_FRESH") != "") {
		return selectivePlacement{}, errIngress
	}
	return selectiveHomePlacement(mode, os.Getenv("S11_HOME_LISTEN"), os.Getenv("S11_HOME_DIAL"), os.Getenv("S11_HOME_ORIGIN"))
}

func (o *labOwner) payload(d labDecision) ([]byte, error) {
	// Exact Core Revocation subset. Test assignment ROUTE = SHA256(exact COSE).
	return fixtureDecisionPayload(o.policy.digest, o.policy.now, d)
}
func (o *labOwner) apply(key ed25519.PublicKey, d labDecision, stamp func(string), stop func() error) error {
	if err := verifyFixtureDecision(key, o.policy.digest, o.policy.now, o.generation, d); err != nil {
		return err
	}
	stamp("verified")
	o.denied = true
	o.generation = d.Generation
	stamp("applied")
	if d.Mode == 2 {
		return stop()
	}
	return nil
}

func TestSelectiveBinding(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	a := labOwner{policy: ingressPolicy{now: 1, digest: sha256.Sum256([]byte("A"))}}
	b := labOwner{policy: ingressPolicy{now: 1, digest: sha256.Sum256([]byte("B"))}}
	stops := 0
	stop := func() error {
		if !a.denied {
			t.Fatal("cancel before withdrawal")
		}
		stops++
		return nil
	}
	stamp := func(string) {}
	for _, m := range []uint64{1, 2, 4} {
		d := labDecision{ID: randomFixtureID(), Generation: m, Mode: m}
		raw, err := a.payload(d)
		if err != nil {
			t.Fatal(err)
		}
		d.Signature = ed25519.Sign(priv, append([]byte(domain), raw...))
		if b.apply(pub, d, stamp, stop) == nil || b.denied {
			t.Fatal("cross-grant acceptance")
		}
		altered := d
		altered.ID[0] ^= 1
		if a.apply(pub, altered, stamp, stop) == nil {
			t.Fatal("modified decision")
		}
		if (a.apply(pub, d, stamp, stop) == nil) != (m != 4) || !a.denied || a.apply(pub, d, stamp, stop) == nil {
			t.Fatal("mode or replay")
		}
		if (m == 1 && stops != 0) || (m != 1 && stops != 1) {
			t.Fatal("incorrect cancellation")
		}
	}
}

type labIO struct {
	start time.Time
	in    *json.Decoder
	out   *json.Encoder
}

func (l labIO) event(name string, value any) error {
	return l.out.Encode(map[string]any{"event": name, "ns": time.Since(l.start).Nanoseconds(), "value": value})
}
func exact(r io.Reader, s string) error {
	b := make([]byte, len(s))
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if string(b) != s {
		return errIngress
	}
	return nil
}
func getRequest(label string) string {
	return "GET /" + label + " HTTP/1.1\r\nHost: service.example:8443\r\n\r\n"
}

const headers = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"

func frame(label string, n int) string {
	phase := "pre"
	if n > 2 {
		phase = "post"
	}
	return fmt.Sprintf("%s-%s-%d\n", label, phase, n)
}
func selectiveRevocationTarget(mode, target string) (string, error) {
	if target == "" {
		return "A", nil
	}
	if mode != "private-dnat" || (target != "A" && target != "B") {
		return "", errIngress
	}
	return target, nil
}

func (l labIO) client(ctx context.Context, label string, dir string) error {
	target, err := selectiveRevocationTarget(os.Getenv("S11_HOME_MODE"), os.Getenv("S11_HOME_TARGET"))
	if err != nil {
		return err
	}
	placement, err := selectivePlacementFromEnv()
	if err != nil {
		return err
	}
	return workloadExchange(ctx, dir, placement.dial, func(ch *ServiceChannel, s *quic.Stream, reconnect func() ([16]byte, error)) error {
		if _, err := io.WriteString(s, FixtureConnect); err != nil {
			return err
		}
		if err := exact(s, FixtureAccepted); err != nil {
			return err
		}
		if _, err := io.WriteString(s, getRequest(label)); err != nil {
			return err
		}
		if err := exact(s, headers); err != nil {
			return err
		}
		id := ch.ChannelID()
		if err := l.event("stream", fmt.Sprintf("%x/%d", id, s.StreamID())); err != nil {
			return err
		}
		for n := 1; n <= 4; n++ {
			if label == target && n == 3 {
				// Wait for the authority barrier before attempting new work.
				var proceed string
				if err := l.in.Decode(&proceed); err != nil || proceed != "applied" {
					return errIngress
				}
				terminate := os.Getenv("S11_EXPECT") == "terminate"
				if terminate {
					var one [1]byte
					count, err := s.Read(one[:])
					var reset *quic.StreamError
					if count != 0 || !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != resetCode {
						return errIngress
					}
					if err = l.event("remote_reset", s.StreamID()); err != nil {
						return err
					}
				}
				// Same authenticated channel, next application stream and credit slot.
				retry, err := ch.OpenApplication(ctx)
				if err != nil {
					return err
				}
				if retry.StreamID() != 8 {
					return errIngress
				}
				pre, err := streamcredit.EncodePreface(id, 1, 1, 1, 8)
				if err != nil {
					return err
				}
				if _, err = retry.Write(pre); err != nil {
					return err
				}
				if err = exact(retry, "\x01"); err != nil {
					return err
				}
				if err = l.event("retry_denied", retry.StreamID()); err != nil {
					return err
				}
				if terminate {
					if os.Getenv("S11_FRESH") == "1" {
						session, err := reconnect()
						if err != nil {
							return err
						}
						return l.event("fresh_grant_revoked", fmt.Sprintf("%x", session))
					}
					return nil
				}
			}
			data := frame(label, n)
			if err := exact(s, data); err != nil {
				return err
			}
			if err := l.event("received", data); err != nil {
				return err
			}
		}
		return nil
	})
}

// Admission and decisions run on the same gateway goroutine.
func (o *labOwner) dispatch(ctx context.Context, s *quic.Stream, label string, retry bool) error {
	if o.denied {
		if _, err := s.Write([]byte{1}); err != nil {
			return err
		}
		return s.Close()
	}
	if retry {
		if _, err := s.Write([]byte{0}); err != nil {
			return err
		}
	}
	if err := exact(s, FixtureConnect); err != nil {
		return err
	}
	if _, err := io.WriteString(s, FixtureAccepted); err != nil {
		return err
	}
	request := getRequest(label)
	if err := exact(s, request); err != nil {
		return err
	}
	if o.hop != nil {
		return o.forward(s, request)
	}
	var dial net.Dialer
	placement, err := selectivePlacementFromEnv()
	if err != nil {
		return err
	}
	backend, err := dial.DialContext(ctx, "tcp", placement.origin)
	if err != nil {
		return err
	}
	o.backend = backend
	deadline, _ := ctx.Deadline()
	if err = backend.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err = io.WriteString(backend, request); err != nil {
		return err
	}
	o.finished = make(chan error, 1)
	go func() { _, err := io.Copy(s, backend); o.finished <- err }()
	return nil
}

func (o *labOwner) stop(ctx context.Context) error {
	if o.hop != nil {
		if err := o.revokeDownstream(ctx); err != nil {
			return err
		}
	}
	o.stream.CancelWrite(resetCode)
	o.stream.CancelRead(resetCode)
	if o.hop != nil {
		return nil
	}
	if err := o.backend.Close(); err != nil {
		return err
	}
	select {
	case err := <-o.finished:
		if !errors.Is(err, net.ErrClosed) {
			return errIngress
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}
func (o *labOwner) retry(ctx context.Context, label string) error {
	s, err := o.conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if s.StreamID() != 8 {
		return errIngress
	}
	deadline, _ := ctx.Deadline()
	if err = s.SetDeadline(deadline); err != nil {
		return err
	}
	pre, err := streamcredit.EncodePreface(o.channel, 1, 1, 1, 8)
	if err != nil {
		return err
	}
	if err = exact(s, string(pre)); err != nil {
		return err
	}
	return o.dispatch(ctx, s, label, true)
}
func (l labIO) gateway(ctx context.Context) error {
	var config struct {
		Key          []byte
		Clients      [2]workloadHello
		CLITestGrant []byte
		CLITestEpoch uint64
	}
	if err := l.in.Decode(&config); err != nil {
		return err
	}
	if len(config.Key) != 32 || bytes.Equal(config.Clients[0].Proof, config.Clients[1].Proof) || bytes.Equal(config.Clients[0].Leaf, config.Clients[1].Leaf) {
		return errIngress
	}
	pool := x509.NewCertPool()
	for _, h := range config.Clients {
		leaf, err := x509.ParseCertificate(h.Leaf)
		if err != nil || leaf.VerifyHostname(clientName) != nil || len(h.Proof) != 32 {
			return errIngress
		}
		pool.AddCert(leaf)
	}
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	placement, err := selectivePlacementFromEnv()
	if err != nil {
		return err
	}
	listener, err := quic.ListenAddr(placement.bind, &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true}, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 3, MaxIncomingUniStreams: -1})
	if err != nil {
		return err
	}
	defer listener.Close()
	owners := map[[32]byte]*labOwner{}
	for i, h := range config.Clients {
		label := []string{"A", "B"}[i]
		policy, wire, err := issueIngress(1750000100, h.Proof)
		if i == 0 && len(config.CLITestGrant) != 0 {
			if config.CLITestEpoch == 0 {
				return errIngress
			}
			wire = config.CLITestGrant
			issuer, decodeErr := hex.DecodeString(roadmapFixtureIssuerHex)
			if decodeErr != nil {
				return decodeErr
			}
			policy = ingressPolicy{now: config.CLITestEpoch, issuer: issuer, proof: h.Proof, digest: sha256.Sum256(wire)}
		}
		if err != nil {
			return err
		}
		if owners[policy.digest] != nil {
			return errIngress
		}
		if err = l.out.Encode(admission{listener.Addr().String(), server.Leaf.Raw, policy.issuer, wire, policy.now, false}); err != nil {
			return err
		}
		conn, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		state := conn.ConnectionState()
		if state.Used0RTT || state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.PeerCertificates) != 1 || !bytes.Equal(state.TLS.PeerCertificates[0].Raw, h.Leaf) {
			return errIngress
		}
		o := &labOwner{label: label, policy: policy, conn: conn}
		o.stream, err = policy.acceptBound(ctx, conn, &o.channel)
		if err != nil {
			return err
		}
		owners[policy.digest] = o
		if os.Getenv("S11_HOPS") == "two" {
			if err = l.bindHop(ctx, o); err != nil {
				return err
			}
			defer o.hop.peer.Close()
		}
		if err = o.dispatch(ctx, o.stream, label, false); err != nil {
			return err
		}
		if o.backend != nil {
			defer o.backend.Close()
		}
		if err = l.event("active", fmt.Sprintf("%x/%d", o.channel, o.stream.StreamID())); err != nil {
			return err
		}
	}
	var input struct {
		Target   [32]byte
		Decision labDecision
	}
	if err = l.in.Decode(&input); err != nil {
		return err
	}
	o := owners[input.Target]
	if o == nil {
		return errIngress
	}
	stamp := func(name string) {
		if err == nil {
			err = l.event(name, fmt.Sprintf("%x", input.Decision.ID))
		}
	}
	if e := o.apply(config.Key, input.Decision, stamp, func() error { return o.stop(ctx) }); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	if input.Decision.Mode == 2 {
		if err = l.event("cancel_confirmed", fmt.Sprintf("%x", o.channel)); err != nil {
			return err
		}
	}
	if err = o.retry(ctx, o.label); err != nil {
		return err
	}
	if err = l.event("retry_checked", o.denied); err != nil {
		return err
	}
	if os.Getenv("S11_FRESH") == "1" {
		if o.label != "A" || !o.denied || input.Decision.Mode != 2 || len(config.CLITestGrant) == 0 {
			return errIngress
		}
		fresh, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		defer fresh.CloseWithError(0, "")
		state, orig := fresh.ConnectionState(), o.conn.ConnectionState()
		if state.Used0RTT || state.TLS.DidResume || state.TLS.NegotiatedProtocol != ALPN ||
			len(state.TLS.PeerCertificates) != 1 || len(orig.TLS.PeerCertificates) != 1 ||
			!state.TLS.PeerCertificates[0].Equal(orig.TLS.PeerCertificates[0]) {
			return errIngress
		}
		var session [16]byte
		stream, err := o.policy.acceptBoundGate(ctx, fresh, nil, func(verified Envelope) bool {
			if bytes.Equal(bytesValue(verified.Body[3]), input.Target[:]) {
				session = verified.SessionID
				return o.denied
			}
			return false
		})
		if stream != nil || !errors.Is(err, errFixtureRevoked) || session == ([16]byte{}) {
			return errIngress
		}
		if err := fresh.CloseWithError(fixtureRevokedCode, "fixture grant revoked"); err != nil {
			return err
		}
		if err := l.event("fresh_grant_revoked", fmt.Sprintf("%x", session)); err != nil {
			return err
		}
	}
	var end string
	if err = l.in.Decode(&end); err != nil || end != "finish" {
		return errIngress
	}
	return nil
}

func (l labIO) origin(ctx context.Context) error {
	placement, err := selectivePlacementFromEnv()
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", placement.origin)
	if err != nil {
		return err
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	if err = listener.(*net.TCPListener).SetDeadline(deadline); err != nil {
		return err
	}
	if err = l.event("ready", true); err != nil {
		return err
	}
	var conns []net.Conn
	counts := map[string]int{}
	for _, label := range []string{"A", "B"} {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		if err = conn.SetDeadline(deadline); err != nil {
			return err
		}
		if err = exact(conn, getRequest(label)); err != nil {
			return err
		}
		counts[label]++
		conns = append(conns, conn)
		if _, err = io.WriteString(conn, headers); err != nil {
			return err
		}
	}
	// Keep accepting throughout the retry window. Any third connection fails.
	extra := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			c.Close()
		}
		extra <- e
	}()
	// The origin is blind to policy. Only observed upstream EOF removes a writer.
	var closed [2]atomic.Bool
	for i, conn := range conns {
		go func() {
			var x [1]byte
			if n, e := conn.Read(x[:]); n == 0 && e == io.EOF {
				closed[i].Store(true)
				_ = l.event("origin_"+[]string{"A", "B"}[i]+"_eof", true)
			}
		}()
	}
	for n := 1; n <= 4; n++ {
		var trigger int
		if err = l.in.Decode(&trigger); err != nil || trigger != n {
			return errIngress
		}
		for i, label := range []string{"A", "B"} {
			if closed[i].Load() {
				continue
			}
			data := frame(label, n)
			if err = l.event("produced", data); err != nil {
				return err
			}
			if _, err = io.WriteString(conns[i], data); err != nil {
				return err
			}
			if err = l.event("sent", data); err != nil {
				return err
			}
		}
	}
	var end string
	if err = l.in.Decode(&end); err != nil || end != "finish" {
		return errIngress
	}
	if err = listener.Close(); err != nil || !errors.Is(<-extra, net.ErrClosed) {
		return errIngress
	}
	return l.event("origin_counts", counts)
}

func TestSelectiveRole(t *testing.T) {
	if os.Getenv("NBSR_S11_LOCAL_SELECTIVE") != "isolated" {
		t.Skip("explicit isolated lab only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	l := labIO{time.Now(), json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)}
	var err error
	switch role := os.Getenv("S11_ROLE"); role {
	case "A", "B":
		err = l.client(ctx, role, t.TempDir())
	case "gateway":
		err = l.gateway(ctx)
	case "origin":
		err = l.origin(ctx)
	default:
		err = errIngress
	}
	if err != nil {
		t.Fatal("lab role failed", err)
	}
}
