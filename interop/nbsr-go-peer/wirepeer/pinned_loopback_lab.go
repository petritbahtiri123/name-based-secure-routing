//go:build roadmap_fixture

package wirepeer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"nbsr.local/interop/nbsr-go-peer/internal/transport"
)

// DialTransportSessionPinnedLoopback uses the same NBSR session handshake as
// the normal readiness path while keeping the lab transport key in memory.
func DialTransportSessionPinnedLoopback(ctx context.Context, ready Readiness, config TransportSessionConfig, client tls.Certificate, gateway *x509.Certificate) (*TransportSession, error) {
	if ready.ServerName != config.DestinationEdge {
		return nil, ErrInvalidSessionConfig
	}
	return dialTransportSession(ctx, config, func() (*Client, error) {
		p, err := transport.DialPinnedLoopback(ctx, ready, client, gateway)
		if err != nil {
			return nil, err
		}
		return &Client{peer: p}, nil
	})
}
