//go:build roadmap_fixture

package transport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/netip"
	"slices"
)

// DialPinnedLoopback is only for the opted-in lab. It takes a locally held
// transport certificate and exact gateway leaf, not private-key file paths.
// Default TLS certificate/hostname verification remains enabled, with an
// additional exact server leaf pin; no public/remote endpoint can be dialed.
func DialPinnedLoopback(ctx context.Context, ready Readiness, client tls.Certificate, gateway *x509.Certificate) (*Peer, error) {
	invalid := errors.New("invalid pinned loopback transport")
	endpoint, err := netip.ParseAddrPort(ready.Endpoint)
	if ctx == nil || err != nil || endpoint.Addr() != netip.MustParseAddr("127.0.0.1") || endpoint.Port() == 0 || ready.ALPN != "nbsr-quic-1" || ready.QUICVersion != "v1" || ready.TLSVersion != "1.3" || ready.ServerName == "" || len(ready.ServerName) > 253 || ready.CADER != "" || ready.ClientCertDER != "" || ready.ClientKeyDER != "" || gateway == nil || len(gateway.Raw) == 0 || len(client.Certificate) != 1 {
		return nil, invalid
	}
	leaf, err := x509.ParseCertificate(client.Certificate[0])
	if err != nil {
		return nil, invalid
	}
	signer, ok := client.PrivateKey.(crypto.Signer)
	if !ok || signer == nil {
		return nil, invalid
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) {
		return nil, invalid
	}
	pin, err := x509.ParseCertificate(gateway.Raw)
	if err != nil || pin.VerifyHostname(ready.ServerName) != nil || !slices.Contains(pin.DNSNames, ready.ServerName) {
		return nil, invalid
	}
	pool := x509.NewCertPool()
	pool.AddCert(pin)
	config := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{{Certificate: [][]byte{append([]byte(nil), leaf.Raw...)}, PrivateKey: signer, Leaf: leaf}}, ServerName: ready.ServerName, NextProtos: []string{ready.ALPN}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) != 1 || !state.PeerCertificates[0].Equal(pin) || state.DidResume {
				return invalid
			}
			return nil
		},
	}
	return dialTLS(ctx, ready, config)
}
