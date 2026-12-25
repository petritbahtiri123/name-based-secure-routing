package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
	"nbsr.local/interop/nbsr-go-peer/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
	"nbsr.local/interop/nbsr-go-peer/internal/core"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

var errIngress = errors.New("ingress rejected")

// These pins come from locally trusted application and grant configuration.
// The incoming request cannot choose a service, origin, key or grant to trust.
type routeOpenPin struct {
	now, port                           uint64
	liveClock                           func() uint64
	dynamicTime                         bool
	service, destinationEdge, issuerKID string
	issuer, proof                       ed25519.PublicKey
	digest                              [32]byte
}

func verifyPinnedRouteOpen(pin routeOpenPin, hello, open Envelope, nonce []byte) (Envelope, error) {
	if pin.service == "" || pin.destinationEdge == "" || pin.issuerKID == "" ||
		pin.port == 0 || pin.port > 65535 || pin.now == 0 || pin.digest == ([32]byte{}) ||
		len(pin.issuer) != ed25519.PublicKeySize || len(pin.proof) != ed25519.PublicKeySize ||
		len(nonce) != 32 || [32]byte(nonce) == ([32]byte{}) {
		return Envelope{}, errIngress
	}
	b := open.Body
	if open.MessageType != RouteOpen || open.Sequence != 2 || open.SessionID == ([16]byte{}) || open.SessionID != hello.SessionID ||
		open.RequestID == hello.RequestID || open.RequestID == ([16]byte{}) || len(bytesValue(b[1])) != 16 || [16]byte(bytesValue(b[1])) == ([16]byte{}) || b[0] != uint64(1) ||
		!bytes.Equal(bytesValue(b[3]), nonce) || b[4] != "tcp" || b[5] != pin.port || b[6] != pin.now {
		return Envelope{}, errIngress
	}
	wire := bytesValue(b[2])
	grant, err := authority.VerifyRouteGrant(wire, pin.issuer, []byte(pin.issuerKID), pin.now)
	if err != nil || grant.Digest != pin.digest || pin.now >= grant.ExpiresAt ||
		grant.ClientSessionKeyThumbprint != sha256.Sum256(pin.proof) || grant.ServiceID != pin.service ||
		len(grant.DestinationEdges) != 1 || grant.DestinationEdges[0] != pin.destinationEdge ||
		len(grant.AllowedPorts) != 1 || grant.AllowedPorts[0] != pin.port {
		return Envelope{}, errIngress
	}
	if pin.liveClock != nil {
		actual := pin.liveClock()
		if actual < grant.NotBefore || actual >= grant.ExpiresAt {
			return Envelope{}, errIngress
		}
	}
	transcript, err := cbor.Encode([]any{"NBSR-ROUTE-OPEN-v2", uint64(2), open.SessionID[:], open.RequestID[:], b[1],
		grant.RouteID[:], grant.ServiceID, pin.destinationEdge, nonce, b[4], b[5], grant.Digest[:], pin.now})
	if err != nil || !ed25519.Verify(pin.proof, transcript, bytesValue(b[7])) {
		return Envelope{}, errIngress
	}
	return Envelope{ProtocolVersion: 2, MessageType: RouteAccept, RequestID: open.RequestID, SessionID: open.SessionID, Sequence: 2,
		Body: map[uint64]any{0: uint64(1), 1: b[1], 2: grant.RouteID[:], 3: grant.Digest[:], 4: pin.now}}, nil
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
	n, err := s.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}

var errIngressRevoked = errors.New("pinned ingress grant revoked")

type routeHandshakeScope struct{ sourceOperator, sourceEdge, destinationOperator string }

// acceptPinnedRoute admits the first authenticated stream of one connection.
// The caller owns the TLS connection and supplies the exact provisioned scope.
func acceptPinnedRoute(ctx context.Context, c *quic.Conn, pin routeOpenPin, scope routeHandshakeScope, bound *[16]byte, denied func(Envelope) bool, controlOut ...**quic.Stream) (*quic.Stream, error) {
	if ctx == nil || c == nil || scope.sourceOperator == "" || scope.sourceEdge == "" || scope.destinationOperator == "" {
		return nil, errIngress
	}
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
		h.Body[4] != pin.destinationEdge || !bytes.Equal(bytesValue(h.Body[6]), pin.proof) {
		return nil, errIngress
	}
	claimed, ok := h.Body[7].(uint64)
	if !ok || claimed == 0 {
		return nil, errIngress
	}
	if pin.dynamicTime {
		if pin.liveClock == nil {
			return nil, errIngress
		}
		actual := pin.liveClock()
		// Transcripts use the client's exact epoch without letting the
		// client set the gateway's wall clock or grant expiry.
		if (actual >= claimed && actual-claimed > 5) || (actual < claimed && claimed-actual > 5) {
			return nil, errIngress
		}
		pin.now = claimed
	} else if claimed != pin.now {
		return nil, errIngress
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	if err = writeIngress(ctrl, Envelope{ProtocolVersion: 2, MessageType: EdgeHello, RequestID: h.RequestID, SessionID: h.SessionID, Sequence: 1,
		Body: map[uint64]any{0: uint64(1), 1: scope.sourceEdge, 2: pin.destinationEdge, 3: h.Body[5], 4: nonce, 5: sha256Bytes(pin.proof), 6: pin.now}}); err != nil {
		return nil, err
	}
	open, err := readIngress(ctrl)
	if err != nil {
		return nil, err
	}
	reply, err := verifyPinnedRouteOpen(pin, h, open, nonce)
	if err != nil {
		return nil, err
	}
	if denied != nil && denied(reply) {
		return nil, errIngressRevoked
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
	if err == nil && len(controlOut) == 1 && controlOut[0] != nil {
		*controlOut[0] = ctrl
	}
	return stream, err
}
