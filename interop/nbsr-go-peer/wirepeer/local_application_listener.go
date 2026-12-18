package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
)

// All material here is supplied by the owner after startup authorization.
// The socket owner must call Close even when Serve returns an error.
type localApplicationRoute struct {
	pin   routeOpenPin
	scope routeHandshakeScope
	peer  *x509.Certificate
}

type localApplicationListener struct {
	listener  *quic.Listener
	transport *quic.Transport
	socket    *net.UDPConn
	closeOnce sync.Once
	closeErr  error
	origin    netip.AddrPort
	routes    []localApplicationRoute
	permit    func([32]byte) bool
	attach    func(context.Context, [32]byte) (context.Context, func(), bool)
}

func bindLocalApplication(addr, origin netip.AddrPort, cert tls.Certificate, routes []localApplicationRoute,
	permit func([32]byte) bool,
) (*localApplicationListener, error) {
	loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if addr.Addr() != loopback || addr.Port() == 0 || origin.Addr() != loopback ||
		origin.Port() == 0 || len(routes) == 0 || len(routes) > 2 ||
		len(cert.Certificate) == 0 || cert.PrivateKey == nil || permit == nil {
		return nil, errIngress
	}
	routes = append([]localApplicationRoute(nil), routes...)
	pool := x509.NewCertPool()
	for i, route := range routes {
		p := route.pin
		s := route.scope
		if route.peer == nil || len(route.peer.Raw) == 0 || (!p.dynamicTime && p.now == 0) || p.port == 0 || p.port > 65535 ||
			p.digest == ([32]byte{}) || len(p.issuer) != ed25519.PublicKeySize || len(p.proof) != ed25519.PublicKeySize ||
			p.service == "" || p.destinationEdge == "" || p.issuerKID == "" ||
			s.sourceOperator == "" || s.sourceEdge == "" || s.destinationOperator == "" {
			return nil, errIngress
		}
		if i != 0 && (route.peer.Equal(routes[0].peer) || p.digest == routes[0].pin.digest ||
			p.service != routes[0].pin.service || p.destinationEdge != routes[0].pin.destinationEdge) {
			return nil, errIngress
		}
		routes[i].pin.issuer = append(ed25519.PublicKey(nil), p.issuer...)
		routes[i].pin.proof = append(ed25519.PublicKey(nil), p.proof...)
		// Do not let the agreed transcript epoch substitute for real time.
		routes[i].pin.liveClock = func() uint64 { return uint64(time.Now().Unix()) }
		pool.AddCert(route.peer)
	}
	socket, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: socket}
	l, err := transport.Listen(&tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, SessionTicketsDisabled: true,
	}, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 2, MaxIncomingUniStreams: -1})
	if err != nil {
		return nil, errors.Join(err, transport.Close(), socket.Close())
	}
	return &localApplicationListener{listener: l, transport: transport, socket: socket, origin: origin, routes: routes, permit: permit}, nil
}

func (l *localApplicationListener) Close() error {
	l.closeOnce.Do(func() {
		l.closeErr = errors.Join(l.transport.Close(), l.socket.Close())
	})
	return l.closeErr
}

func (l *localApplicationListener) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	slots := make(chan struct{}, 8)
	for {
		select {
		case <-ctx.Done():
			return nil
		case slots <- struct{}{}:
		}
		conn, err := l.listener.Accept(ctx)
		if err != nil {
			<-slots
			if ctx.Err() != nil || errors.Is(err, quic.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer conn.CloseWithError(0, "")
			peers := conn.ConnectionState().TLS.PeerCertificates
			for _, route := range l.routes {
				if len(peers) != 1 || !peers[0].Equal(route.peer) {
					continue
				}
				request, done := context.WithTimeout(ctx, 5*time.Second)
				var detach func()
				if l.attach != nil {
					var allowed bool
					request, detach, allowed = l.attach(request, route.pin.digest)
					if !allowed {
						done()
						return
					}
				}
				err := servePinnedLocalApplication(request, conn, route.pin, route.scope, route.peer, l.origin, l.permit)
				if detach != nil {
					detach()
				}
				done()
				if err == nil {
					// Give the client time to read the flushed stream before closing QUIC.
					select {
					case <-ctx.Done():
					case <-conn.Context().Done():
					case <-time.After(5 * time.Second):
					}
				}
				return
			}
		}()
	}
}
