package wirepeer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/netip"

	quic "github.com/quic-go/quic-go"
)

const localApplicationMaxBytes = 4096
const localRuntimeResponseMaxBytes = 8192

// servePinnedLocalApplication serves one bounded GET / on one authenticated
// QUIC stream. The caller owns the connection and supplies a context canceled
// on stop or on invalidation of its live authorization. Nothing here starts
// a listener or creates TLS/route authority.
func servePinnedLocalApplication(ctx context.Context, conn *quic.Conn, pin routeOpenPin,
	scope routeHandshakeScope, peer *x509.Certificate, origin netip.AddrPort, permit func([32]byte) bool,
) error {
	return servePinnedLocalApplicationWithTrace(ctx, conn, pin, scope, peer, origin, permit, nil)
}

// The trace callback is opt-in; the normal gateway still forwards no client headers.
func servePinnedLocalApplicationWithTrace(ctx context.Context, conn *quic.Conn, pin routeOpenPin,
	scope routeHandshakeScope, peer *x509.Certificate, origin netip.AddrPort, permit func([32]byte) bool,
	trace func(*http.Request) (string, bool),
) error {
	return servePinnedLocalApplicationWithBoundary(ctx, conn, pin, scope, peer, origin, permit, trace, nil)
}

// An optional separately enabled lab profile may bind its authority to the
// already verified ROUTE_ACCEPT. Nil preserves the frozen/default path.
func servePinnedLocalApplicationWithBoundary(ctx context.Context, conn *quic.Conn, pin routeOpenPin,
	scope routeHandshakeScope, peer *x509.Certificate, origin netip.AddrPort, permit func([32]byte) bool,
	trace func(*http.Request) (string, bool), observed func(Envelope) bool,
) (result error) {
	stream, err := acceptPinnedLocalRoute(ctx, conn, pin, scope, peer, origin, permit, observed, nil)
	if err != nil {
		return err
	}
	return forwardPinnedLocalApplication(ctx, stream, pin, origin, permit, trace)
}

func acceptPinnedLocalRoute(ctx context.Context, conn *quic.Conn, pin routeOpenPin, scope routeHandshakeScope, peer *x509.Certificate, origin netip.AddrPort, permit func([32]byte) bool, observed func(Envelope) bool, bound *[16]byte, controlOut ...**quic.Stream) (*quic.Stream, error) {
	if ctx == nil || conn == nil || peer == nil || permit == nil ||
		origin.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || origin.Port() == 0 {
		return nil, errIngress
	}
	state := conn.ConnectionState()
	if state.Used0RTT || state.TLS.DidResume || state.TLS.Version != tls.VersionTLS13 ||
		state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.VerifiedChains) == 0 ||
		len(state.TLS.PeerCertificates) != 1 || !state.TLS.PeerCertificates[0].Equal(peer) {
		return nil, errIngress
	}
	return acceptPinnedRoute(ctx, conn, pin, scope, bound, func(reply Envelope) bool { return !permit(pin.digest) || (observed != nil && !observed(reply)) }, controlOut...)
}

func forwardPinnedLocalApplication(ctx context.Context, stream *quic.Stream, pin routeOpenPin, origin netip.AddrPort, permit func([32]byte) bool, trace func(*http.Request) (string, bool)) error {
	return forwardPinnedLocalApplicationWithAdmission(ctx, stream, pin, origin, permit, nil, trace)
}

// New-use authorization is checked immediately before originating the request;
// ongoing authorization is checked separately for each response chunk.
func forwardPinnedLocalApplicationWithAdmission(ctx context.Context, stream *quic.Stream, pin routeOpenPin, origin netip.AddrPort, permit, admit func([32]byte) bool, trace func(*http.Request) (string, bool), finished ...func()) (result error) {
	strict := admit != nil
	if !strict {
		admit = permit
	}
	defer stream.CancelRead(0)
	defer func() {
		if len(finished) == 1 && finished[0] != nil {
			finished[0]()
		}
		if result != nil && pin.dynamicTime {
			stream.CancelWrite(0)
		}
		_ = stream.Close()
	}()
	stopRead := context.AfterFunc(ctx, func() { stream.CancelRead(0); stream.CancelWrite(0) })
	defer stopRead()

	wire, err := io.ReadAll(io.LimitReader(stream, localApplicationMaxBytes+1))
	if err != nil || len(wire) > localApplicationMaxBytes {
		return errIngress
	}
	reader := bufio.NewReader(bytes.NewReader(wire))
	req, err := http.ReadRequest(reader)
	if err != nil {
		return errIngress
	}
	defer req.Body.Close()
	if req.Method != http.MethodGet || req.RequestURI != "/" || req.Host != pin.service ||
		req.Body != http.NoBody || req.ContentLength != 0 || len(req.TransferEncoding) != 0 ||
		len(wire) < 4 || !bytes.HasSuffix(wire, []byte("\r\n\r\n")) {
		return errIngress
	}
	// A single request per application stream: never forward appended bytes.
	if _, err := reader.Peek(1); err != io.EOF {
		return errIngress
	}
	if ctx.Err() != nil || !admit(pin.digest) {
		return errIngressRevoked
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+origin.String()+"/", nil)
	if err != nil {
		return errIngress
	}
	request.Host = pin.service
	if trace != nil {
		id, ok := trace(req)
		if !ok {
			return errIngress
		}
		request.Header.Set("X-NBSR-Lab-Request-ID", id)
	}
	// No HTTP proxy, redirects, or user-controlled upstream details.
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if strict && (ctx.Err() != nil || !admit(pin.digest)) {
		return errIngressRevoked
	}
	reply, err := client.Do(request)
	if err != nil {
		return errIngress
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		return errIngress
	}
	if pin.dynamicTime {
		return streamBoundedLocalResponse(ctx, stream, reply, func() bool { return permit(pin.digest) })
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, localApplicationMaxBytes+1))
	if err != nil || len(body) > localApplicationMaxBytes || ctx.Err() != nil || !permit(pin.digest) {
		return errIngress
	}
	if _, err := fmt.Fprintf(stream, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body)); err != nil {
		return err
	}
	n, err := stream.Write(body)
	if err == nil && n != len(body) {
		return io.ErrShortWrite
	}
	return err
}

func streamBoundedLocalResponse(ctx context.Context, out io.Writer, reply *http.Response, permit func() bool) error {
	count := reply.ContentLength
	if count < 0 || count > localRuntimeResponseMaxBytes || ctx.Err() != nil || !permit() {
		return errIngress
	}
	if _, err := fmt.Fprintf(out, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", count); err != nil {
		return err
	}
	var buffer [1024]byte
	for count > 0 {
		n, err := reply.Body.Read(buffer[:min(int64(len(buffer)), count)])
		if ctx.Err() != nil || !permit() {
			return errIngressRevoked
		}
		if n > 0 {
			m, e := out.Write(buffer[:n])
			if e != nil {
				return e
			}
			if m != n {
				return io.ErrShortWrite
			}
			count -= int64(n)
		}
		if count == 0 && (err == nil || err == io.EOF) {
			return nil
		}
		if err != nil || n == 0 {
			return errIngress
		}
	}
	return nil
}
