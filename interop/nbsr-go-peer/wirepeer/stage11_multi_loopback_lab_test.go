//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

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

// Only remote TLS certificate authentication alerts qualify as denied; I/O,
// handshake timeouts and arbitrary QUIC failures do not count as authorization evidence.
func splitMultiDeniedTLS(ctx context.Context, client *liveClientFixture) error {
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	// Client-side QUIC dial can return before the server rejects the client cert.
	// Perform a real NBSR handshake and wait for the remote authentication decision.
	var peer *TransportSession
	var err error
	if client.client != nil {
		endpoint := *client.client.Transport
		endpoint.policy.now = uint64(time.Now().Unix())
		peer, _, err = endpoint.dial(probe)
	} else {
		scope := (ingressPolicy{}).routeScope()
		h := TransportSessionConfig{SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, ProofPublicKey: client.public(), NowUnix: uint64(time.Now().Unix())}
		if _, err = rand.Read(h.ClientNonce[:]); err != nil {
			return err
		}
		peer, err = DialTransportSession(probe, client.ready, h)
	}
	if peer != nil {
		_ = peer.Close()
	}
	var auth *quic.TransportError
	if errors.As(err, &auth) && auth.Remote && probe.Err() == nil {
		switch uint64(auth.ErrorCode) {
		case 0x12a, 0x12b, 0x12c, 0x12d, 0x12e, 0x130, 0x174:
			return nil
		}
	}
	return fmt.Errorf("expected remote TLS authorization alert: %v", err)
}

func splitMultiPairForClient(t *testing.T, now time.Time, installation [16]byte, c *liveClientFixture, code string) splitPairWire {
	t.Helper()
	p, _, err := newLiveLabPairing(now, installation, c)
	if err != nil {
		t.Fatal(err)
	}
	p.codeHash = sha256.Sum256([]byte(code))
	p.signature = ed25519.Sign(c.proof, liveEnrollmentBytes(installation, p))
	return splitPairWire{p.leaf, p.proof, p.challenge, p.codeHash, p.signature, p.created, p.expires}
}
func splitMultiSetGrant(c *liveClientFixture, authority *splitMultiAuthority, grant splitPairMsg, address string) {
	pub := c.public()
	p := ingressPolicy{now: grant.Epoch, issuer: authority.issuer.Public().(ed25519.PublicKey), proof: pub[:], digest: sha256.Sum256(grant.Grant)}
	ready := c.ready
	ready.Endpoint = address
	c.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: serviceName}, Transport: &roadmapEndpoint{scope: p.routeScope(), ready: ready, policy: p, wire: grant.Grant, proof: c.proof, cert: c.tls.Leaf}}
}

func TestSplitMultiGatewayLoopbackContinuity(t *testing.T) {
	for _, target := range []int{0, 1} {
		t.Run([]string{"revoke-first", "revoke-second"}[target], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			now := time.Now()
			installation := randomFixtureID()
			authority, err := newSplitMultiAuthority(now, installation, 4, 2, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
			if err != nil {
				t.Fatal(err)
			}
			clients := make([]*liveClientFixture, 2)
			for i := range clients {
				clients[i], err = makeLiveClient(t.TempDir(), "device", tls.Certificate{Certificate: server.Certificate})
				if err != nil {
					t.Fatal(err)
				}
			}
			ids := []string{"00000000000000000000000000000001", "00000000000000000000000000000002"}
			extraID := "00000000000000000000000000000003"
			release := []chan string{make(chan string, 1), make(chan string, 1)}
			finished := []chan struct{}{make(chan struct{}), make(chan struct{})}
			var mu sync.Mutex
			hits := map[string]int{}
			after := map[string]string{}
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id := r.Header.Get("X-NBSR-Lab-Request-ID")
				mu.Lock()
				hits[id]++
				mu.Unlock()
				if id == extraID {
					_, _ = io.WriteString(w, "extra")
					return
				}
				index := -1
				for i, v := range ids {
					if id == v {
						index = i
					}
				}
				if index < 0 {
					http.Error(w, "unexpected request", http.StatusBadRequest)
					return
				}
				defer close(finished[index])
				w.Header().Set("Content-Length", "17")
				_, _ = io.WriteString(w, "P")
				w.(http.Flusher).Flush()
				select {
				case payload := <-release[index]:
					mu.Lock()
					after[id] = payload
					mu.Unlock()
					_, _ = io.WriteString(w, payload)
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			}))
			defer origin.Close()
			gateway, err := bindLiveGatewayAt(ctx, authority.gate, netip.MustParseAddrPort("127.0.0.1:0"), server, [32]byte(authority.issuer.Public().(ed25519.PublicKey)), netip.MustParseAddrPort(origin.Listener.Addr().String()), splitTrace)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := gateway.close(); err != nil {
					t.Error(err)
				}
			}()
			address := gateway.listener.Addr().String()
			instance := gateway.listener
			labels := make([]string, 2)
			grants := make([]splitPairMsg, 2)
			for i, c := range clients {
				c.ready.Endpoint = address
				if err := splitMultiDeniedTLS(ctx, c); err != nil {
					t.Fatal("pre-authorization", err)
				}
				q := splitMultiPairForClient(t, now, installation, c, []string{"11111111", "22222222"}[i])
				labels[i], err = authority.submit(now, q, splitPickup(ids[i]))
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(authority.registry.pending(now)) != 2 {
				t.Fatal("independent pending requests missing")
			}
			for i, c := range clients {
				if err = authority.approve(now, labels[i], []string{"11111111", "22222222"}[i]); err != nil {
					t.Fatal(err)
				}
				if err := splitMultiDeniedTLS(ctx, c); err != nil {
					t.Fatal("approval alone", err)
				}
				if _, err = authority.grant(now, labels[i], serviceName); err != nil {
					t.Fatal(err)
				}
				grants[i], err = authority.take(now, labels[i], splitPickup(ids[i]))
				if err != nil {
					t.Fatal(err)
				}
				splitMultiSetGrant(c, authority, grants[i], address)
			}
			streams := make([]*splitMultiActiveStream, 2)
			for i, c := range clients {
				streams[i], err = splitMultiOpen(ctx, c.client, ids[i])
				if err != nil {
					t.Fatal(err)
				}
				defer streams[i].close()
				var first [1]byte
				if _, err = io.ReadFull(streams[i].body, first[:]); err != nil || first[0] != 'P' {
					t.Fatal("initial application bytes not observed", err)
				}
			}
			sibling := 1 - target
			original := streams[sibling]
			logical := original.peer.config.SessionID
			channel := original.channel.ChannelID()
			stream := original.stream.StreamID()
			revision, err := authority.revoke(time.Now(), labels[target])
			if err != nil || revision != 4 {
				t.Fatal("applied revoke missing", err)
			}
			if authority.gate.permits(sha256.Sum256(grants[target].Grant)) {
				t.Fatal("old grant still admitted")
			}
			var one [1]byte
			n, err := streams[target].body.Read(one[:])
			var reset *quic.StreamError
			if n != 0 || !errors.As(err, &reset) || !reset.Remote || reset.ErrorCode != 0 {
				t.Fatalf("target was not explicitly reset: %d %v", n, err)
			}
			select {
			case <-finished[target]:
			case <-ctx.Done():
				t.Fatal("revoked origin not cancelled")
			}
			if err := splitMultiDeniedTLS(ctx, clients[target]); err != nil {
				t.Fatal("post-revoke new use", err)
			}
			// Prove fresh unrelated application bytes while the original sibling stream is still open.
			extra, err := splitFetch(ctx, clients[sibling].client, extraID)
			if err != nil || string(extra) != "extra" {
				t.Fatal("unaffected additional stream failed", err)
			}
			var challenge [8]byte
			if _, err = rand.Read(challenge[:]); err != nil {
				t.Fatal(err)
			}
			fresh := hex.EncodeToString(challenge[:])
			release[sibling] <- fresh
			got, err := io.ReadAll(original.body)
			if err != nil || string(got) != fresh {
				t.Fatal("original sibling stream lost new data", err)
			}
			if streams[sibling] != original || original.peer.config.SessionID != logical || original.channel.ChannelID() != channel || original.stream.StreamID() != stream || gateway.listener != instance || authority.revision != revision {
				t.Fatal("hidden reconnect, grant replacement or gateway restart")
			}
			mu.Lock()
			defer mu.Unlock()
			if len(hits) != 3 || hits[ids[0]] != 1 || hits[ids[1]] != 1 || hits[extraID] != 1 || after[ids[sibling]] != fresh || after[ids[target]] != "" {
				t.Fatal("origin correlation failed")
			}
			t.Logf("revision=%d target_remote_reset=true new_use_denied=true original_sibling_continuity=true origin_receipts=%d", revision, len(hits))
		})
	}
}
