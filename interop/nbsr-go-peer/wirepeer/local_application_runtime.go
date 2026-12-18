package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
)

// LocalHTTPRoute contains only operator-pinned material. It never follows a
// client-specified target or imports a development/test authority.
type LocalHTTPRoute struct {
	Service, DestinationEdge, IssuerKID             string
	SourceOperator, SourceEdge, DestinationOperator string
	Port                                            uint16
	Issuer, ClientProof, GrantDigest                [32]byte
	ClientCertificate                               *x509.Certificate
}

type LocalHTTPGateway struct{ listener *localApplicationListener }

func BindLocalHTTPGateway(gateway, origin netip.AddrPort, cert tls.Certificate, pins []LocalHTTPRoute,
	permit func([32]byte) bool,
	attach func(context.Context, [32]byte) (context.Context, func(), bool),
) (*LocalHTTPGateway, error) {
	routes := make([]localApplicationRoute, 0, 2)
	if len(pins) < 1 || len(pins) > 2 {
		return nil, errIngress
	}
	for _, p := range pins {
		if p.Issuer == ([32]byte{}) || p.ClientProof == ([32]byte{}) || p.DestinationEdge == "" {
			return nil, errIngress
		}
		routes = append(routes, localApplicationRoute{
			pin: routeOpenPin{dynamicTime: true, port: uint64(p.Port), service: p.Service, destinationEdge: p.DestinationEdge,
				issuerKID: p.IssuerKID, issuer: ed25519.PublicKey(p.Issuer[:]), proof: ed25519.PublicKey(p.ClientProof[:]), digest: p.GrantDigest},
			scope: routeHandshakeScope{p.SourceOperator, p.SourceEdge, p.DestinationOperator}, peer: p.ClientCertificate,
		})
	}
	listener, err := bindLocalApplication(gateway, origin, cert, routes, permit)
	if err != nil {
		return nil, err
	}
	listener.attach = attach
	return &LocalHTTPGateway{listener}, nil
}

func (g *LocalHTTPGateway) Serve(ctx context.Context) error { return g.listener.serve(ctx) }
func (g *LocalHTTPGateway) Close() error                    { return g.listener.Close() }
