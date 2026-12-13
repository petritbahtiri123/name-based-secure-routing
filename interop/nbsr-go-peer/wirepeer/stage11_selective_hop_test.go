//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	quic "github.com/quic-go/quic-go"
	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
)

// A verified downstream channel is owned by exactly one admitted ingress grant.
// Nothing from the client key or its route is forwarded to the destination.
type relayHop struct {
	peer     *TransportSession
	channel  *ServiceChannel
	response *quic.Stream
}

type downstreamConfig struct {
	Endpoint           string
	Material           [][]byte
	Grant, Issuer, Kid []byte
	Epoch              uint64
}

func (l labIO) downstream(ctx context.Context) (*relayHop, error) {
	var cfg downstreamConfig
	if l.in.Decode(&cfg) != nil || len(cfg.Material) != 3 || len(cfg.Issuer) != 32 || len(cfg.Kid) == 0 {
		return nil, errIngress
	}
	endpoint, err := netip.ParseAddrPort(cfg.Endpoint)
	if err != nil || endpoint.Addr() != netip.MustParseAddr("10.77.0.1") || endpoint.Port() < 1024 {
		return nil, errIngress
	}
	dir, err := os.MkdirTemp("", "selective-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ready := Readiness{Endpoint: cfg.Endpoint, ServerName: "destination.edge", ALPN: ALPN, TLSVersion: TLSVersion, QUICVersion: QUICVersion,
		CADER: filepath.Join(dir, "ca"), ClientCertDER: filepath.Join(dir, "cert"), ClientKeyDER: filepath.Join(dir, "key")}
	for i, path := range []string{ready.CADER, ready.ClientCertDER, ready.ClientKeyDER} {
		if err = os.WriteFile(path, cfg.Material[i], 0600); err != nil {
			return nil, err
		}
	}
	// Public Core test vector, only in the isolated test binary's scratch image.
	raw, err := os.ReadFile("/test-only-session-ed25519-seed.hex")
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != 32 {
		return nil, errIngress
	}
	key := ed25519.NewKeyFromSeed(seed)
	hello := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: "source.operator", SourceEdge: "source.edge", DestinationOperator: "destination.operator", DestinationEdge: "destination.edge", NowUnix: cfg.Epoch, ProofPublicKey: [32]byte(key.Public().(ed25519.PublicKey))}
	rand.Read(hello.ClientNonce[:])
	peer, err := DialTransportSession(ctx, ready, hello)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			peer.Close()
		}
	}()
	channel, binding, err := peer.OpenServiceChannel(ctx, ServiceChannelConfig{RequestID: randomFixtureID(), ChannelID: randomFixtureID(), ExactRouteGrant: cfg.Grant, IssuerPublicKey: [32]byte(cfg.Issuer), IssuerKID: cfg.Kid, OpenedAt: cfg.Epoch,
		SignProof: func(ctx context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), ctx.Err() }})
	if err != nil || binding.ServiceIdentity != serviceName || binding.GrantDigest != sha256.Sum256(cfg.Grant) || binding.Port != 8443 || binding.Transport != "tcp" {
		return nil, errIngress
	}
	stream, err := channel.OpenFixtureStream(ctx)
	if err != nil {
		return nil, err
	}
	ok = true
	return &relayHop{peer, channel, stream.(*quic.Stream)}, nil
}

func (o *labOwner) forward(s *quic.Stream, request string) error {
	r := o.hop.response
	if _, err := io.WriteString(r, request); err != nil {
		return err
	}
	if err := r.Close(); err != nil {
		return err
	} // request FIN only
	o.finished = make(chan error, 1)
	go func() { _, err := io.Copy(s, r); o.finished <- err }()
	return nil
}

func (o *labOwner) revokeDownstream(ctx context.Context) error {
	h := o.hop
	ch := h.channel
	id := randomFixtureID()
	// Frozen Core v0.2 ROUTE_REVOKE. HELLO and ROUTE_OPEN used sequences 1 and 2.
	raw, err := cbor.Encode(map[uint64]any{0: 2, 1: 13, 2: id[:], 3: h.peer.config.SessionID[:], 4: 3,
		5: map[uint64]any{0: 1, 1: ch.channelID[:], 2: ch.routeID[:], 3: ch.grantDigest[:], 4: h.peer.config.NowUnix}})
	if err != nil {
		return err
	}
	if err = h.peer.client.SendRawControl(raw); err != nil {
		return err
	}
	select {
	case err = <-o.finished:
		var reset *quic.StreamError
		if !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != 1 {
			return errIngress
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func (l labIO) bindHop(ctx context.Context, o *labOwner) error {
	if err := l.event("need_hop", o.label); err != nil {
		return err
	}
	hop, err := l.downstream(ctx)
	if err != nil {
		return err
	}
	o.hop = hop
	if err = l.event("bound", fmt.Sprintf("%x/%x/%x", o.channel, hop.channel.channelID, hop.channel.grantDigest)); err != nil {
		hop.peer.Close()
		return err
	}
	return nil
}
