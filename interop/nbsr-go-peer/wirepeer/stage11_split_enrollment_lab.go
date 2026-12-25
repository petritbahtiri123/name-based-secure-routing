//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Test-only bridge. No private key or human-entered code is in the request.
type splitPairWire struct {
	Leaf             []byte
	Proof            [32]byte
	Challenge        [16]byte
	CodeHash         [32]byte
	Signature        []byte
	Created, Expires time.Time
}

func acceptSplitPair(now time.Time, install [16]byte, q splitPairWire) (*liveLabPairing, error) {
	if len(q.Leaf) == 0 || len(q.Leaf) > 4096 || len(q.Signature) != ed25519.SignatureSize ||
		q.Proof == ([32]byte{}) || q.Challenge == ([16]byte{}) ||
		(q.Expires.Sub(q.Created) != 30*time.Second && q.Expires.Sub(q.Created) != 2*time.Minute) {
		return nil, errLiveLab
	}
	leaf, err := x509.ParseCertificate(q.Leaf)
	if err != nil || leaf.IsCA || leaf.VerifyHostname(clientName) != nil {
		return nil, errLiveLab
	}
	p := &liveLabPairing{leaf: q.Leaf, proof: q.Proof, challenge: q.Challenge, codeHash: q.CodeHash, signature: q.Signature, created: q.Created, expires: q.Expires}
	if !p.pending(now) || !ed25519.Verify(p.proof[:], liveEnrollmentBytes(install, p), p.signature) {
		return nil, errLiveLab
	}
	return p, nil
}

type splitReceipt struct {
	ID string
	At time.Time
}
type splitPairMsg struct {
	RequestID             string
	At                    time.Time
	Revision              uint64
	Audit                 []splitReceipt
	Op, Code, Service     string
	PageDigest            string
	Body                  []byte
	Server, Issuer, Grant []byte
	Pair                  *splitPairWire
	Installation          [16]byte
	Epoch                 uint64
	Receipts              int32
}

type splitMultiActiveStream struct {
	peer    *TransportSession
	channel *ServiceChannel
	stream  ApplicationStream
	body    io.ReadCloser
}

func (s *splitMultiActiveStream) close() { _ = s.body.Close(); _ = s.peer.Close() }

func splitMultiOpen(ctx context.Context, client *RoadmapRuntimeClient, id string) (*splitMultiActiveStream, error) {
	endpoint := *client.Transport
	endpoint.policy.now = uint64(time.Now().Unix())
	peer, ch, err := endpoint.dial(ctx)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = peer.Close()
		}
	}()
	raw, err := ch.OpenFixtureStream(ctx)
	if err != nil {
		return nil, err
	}
	if _, err = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %s\r\n\r\n", client.Route.Service, id); err != nil {
		return nil, err
	}
	if err = raw.Close(); err != nil {
		return nil, err
	}
	response, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, errLiveLab
	}
	success = true
	return &splitMultiActiveStream{peer: peer, channel: ch, stream: raw, body: response.Body}, nil
}
