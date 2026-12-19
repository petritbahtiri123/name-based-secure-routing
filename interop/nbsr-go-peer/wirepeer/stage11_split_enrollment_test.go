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
	"encoding/json"
	"errors"
	"fmt"
	quic "github.com/quic-go/quic-go"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSplitEnrollmentKeepsApprovalSeparate(t *testing.T) {
	now := time.Now()
	install := randomFixtureID()
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	client, err := makeLiveClient(t.TempDir(), "windows", tls.Certificate{Certificate: server.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	p, code, err := newLiveLabPairing(now, install, client)
	if err != nil {
		t.Fatal(err)
	}
	req := splitPairWire{p.leaf, p.proof, p.challenge, p.codeHash, p.signature, p.created, p.expires}
	if _, err = acceptSplitPair(now, randomFixtureID(), req); err == nil {
		t.Fatal("accepted wrong installation")
	}
	if _, err = acceptSplitPair(now.Add(time.Minute), install, req); err == nil {
		t.Fatal("accepted expired request")
	}
	accepted, err := acceptSplitPair(now, install, req)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.used || accepted.approve(now, install, "invalid") || !accepted.approve(now, install, code) || accepted.approve(now, install, code) {
		t.Fatal("approval order or one-use control failed")
	}
}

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

func splitRequestIDValid(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func splitTrace(req *http.Request) (string, bool) {
	ids := req.Header.Values("X-NBSR-Lab-Request-ID")
	if len(ids) != 1 || !splitRequestIDValid(ids[0]) {
		return "", false
	}
	return ids[0], true
}

func splitFetch(ctx context.Context, c *RoadmapRuntimeClient, id string) ([]byte, error) {
	if !splitRequestIDValid(id) {
		return nil, errLiveLab
	}
	client := *c.Transport
	client.policy.now = uint64(time.Now().Unix())
	peer, ch, e := client.dial(ctx)
	if e != nil {
		return nil, e
	}
	defer peer.Close()
	raw, e := ch.OpenFixtureStream(ctx)
	if e != nil {
		return nil, e
	}
	if _, e = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %s\r\n\r\n", c.Route.Service, id); e != nil {
		return nil, e
	}
	if e = raw.Close(); e != nil {
		return nil, e
	}
	resp, e := http.ReadResponse(bufio.NewReader(raw), nil)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, errLiveLab
	}
	return io.ReadAll(io.LimitReader(resp.Body, localRuntimeResponseMaxBytes+1))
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

func TestSplitEnrollmentWorker(t *testing.T) {
	role := os.Getenv("NBSR_SPLIT_PAIR_LAB")
	if role == "" {
		t.Skip("opt-in isolated lab")
	}
	lifetime, pairingWindow := time.Minute, 30*time.Second
	if os.Getenv("NBSR_SPLIT_PAIR_CONSOLE") == "isolated-manual" {
		lifetime, pairingWindow = 10*time.Minute, 2*time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), lifetime-5*time.Second)
	defer cancel()
	p, err := selectiveHomePlacement("private-dnat", os.Getenv("S11_HOME_LISTEN"), os.Getenv("S11_HOME_DIAL"), "127.0.0.1:19081")
	if err != nil {
		t.Fatal(err)
	}
	// The test harness owns local SSH pipes. Bound input to this single drill.
	dec := json.NewDecoder(io.LimitReader(os.Stdin, 1<<17))
	enc := json.NewEncoder(os.Stdout)
	write := func(m splitPairMsg) {
		t.Helper()
		if e := enc.Encode(m); e != nil {
			t.Fatal(e)
		}
	}
	next := func() splitPairMsg {
		t.Helper()
		var m splitPairMsg
		if e := dec.Decode(&m); e != nil {
			t.Fatal(e)
		}
		return m
	}
	if role == "client" {
		h := next()
		cert, err := x509.ParseCertificate(h.Server)
		if h.Op != "ready" || err != nil || cert.VerifyHostname(ingressName) != nil || len(h.Issuer) != 32 {
			t.Fatal("invalid isolated server bootstrap")
		}
		c, err := makeLiveClientUntil(t.TempDir(), "windows", tls.Certificate{Certificate: [][]byte{h.Server}}, lifetime)
		if err != nil {
			t.Fatal(err)
		}
		address := net.JoinHostPort(p.dial, strconv.Itoa(int(netip.MustParseAddrPort(p.bind).Port())))
		var active io.ReadCloser
		defer func() {
			if active != nil {
				_ = active.Close()
			}
		}()
		for {
			m := next()
			switch m.Op {
			case "pair":
				q, code, e := newLiveLabPairingUntil(time.Now(), h.Installation, c, pairingWindow)
				if e != nil {
					t.Fatal(e)
				}
				write(splitPairMsg{Op: "windows_code", Code: code, Pair: &splitPairWire{q.leaf, q.proof, q.challenge, q.codeHash, q.signature, q.created, q.expires}})
			case "probe":
				if !c.denied(ctx, address) {
					t.Fatal("client denial not observed")
				}
				write(splitPairMsg{Op: "denied"})
			case "grant":
				if m.Service != serviceName || len(m.Grant) == 0 || len(m.Grant) > 4096 {
					t.Fatal("invalid grant delivery")
				}
				pub := c.public()
				pin := ingressPolicy{now: m.Epoch, issuer: h.Issuer, proof: pub[:], digest: sha256.Sum256(m.Grant)}
				ready := c.ready
				ready.Endpoint = address
				c.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: serviceName}, Transport: &roadmapEndpoint{
					scope: pin.routeScope(), ready: ready, policy: pin, wire: m.Grant, proof: c.proof, cert: c.tls.Leaf,
				}}
				if h.PageDigest != "" {
					write(splitPairMsg{Op: "browser_ready"})
					continue
				}
				out, e := c.client.Fetch(ctx)
				if e != nil || string(out) != "NBSR-DUMMY-APP" {
					t.Fatalf("application fetch: %v", e)
				}
				write(splitPairMsg{Op: "application_verified"})
			case "browser":
				if h.PageDigest == "" || !splitRequestIDValid(m.RequestID) {
					t.Fatal("browser not enabled")
				}
				if c.client == nil {
					if !c.denied(ctx, address) {
						t.Fatal("pre-grant denial not observed")
					}
					write(splitPairMsg{Op: "denied"})
					continue
				}
				req, cancel := context.WithTimeout(ctx, 4*time.Second)
				out, e := splitFetch(req, c.client, m.RequestID)
				timedOut := req.Err() != nil
				cancel()
				if e != nil {
					if timedOut {
						write(splitPairMsg{Op: "unavailable"})
					} else {
						write(splitPairMsg{Op: "denied"})
					}
					continue
				}
				sum := sha256.Sum256([]byte(out))
				if hex.EncodeToString(sum[:]) != h.PageDigest {
					t.Fatal("unexpected private index index response")
				}
				write(splitPairMsg{Op: "page", Body: []byte(out)})
			case "hold":
				if c.client == nil || active != nil {
					t.Fatal("unexpected active stream")
				}
				active, err = openLivePrefix(ctx, c, []byte("P"))
				if err != nil {
					t.Fatal(err)
				}
				write(splitPairMsg{Op: "active_bytes_received"})
			case "check_reset":
				if active == nil {
					t.Fatal("no active stream")
				}
				var b [1]byte
				n, e := active.Read(b[:])
				var reset *quic.StreamError
				if n != 0 || !errors.As(e, &reset) || !reset.Remote {
					t.Fatalf("expected remote stream reset: %d %v", n, e)
				}
				write(splitPairMsg{Op: "active_stream_reset"})
			case "exit":
				return
			default:
				t.Fatal("unknown client operation")
			}
		}
	}
	if role != "admin" {
		t.Fatal("unknown worker role")
	}
	server, err := fixtureLeafUntil(ingressName, x509.ExtKeyUsageServerAuth, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	issuer, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	op, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	install := randomFixtureID()
	gate := &liveLabGate{installation: install, operator: op, floor: t.TempDir(), active: make(map[[32]byte]map[*context.CancelFunc]bool)}
	snap := liveSnapshot{Installation: install, Service: serviceName, Revision: 1, Expires: time.Now().Add(55 * time.Second).Unix()}
	apply := func() {
		t.Helper()
		if snap.Revision > 1 {
			snap.Expires = time.Now().Add(3 * time.Minute).Unix()
		}
		raw, e := json.Marshal(snap)
		if e != nil {
			t.Fatal(e)
		}
		if e = gate.apply(snap, ed25519.Sign(key, append([]byte(liveLabTag), raw...))); e != nil {
			t.Fatal(e)
		}
	}
	apply()
	var page []byte
	var pageDigest string
	if path := os.Getenv("NBSR_SPLIT_PAIR_ORIGIN"); path != "" {
		info, e := os.Lstat(path)
		if e != nil || filepath.Base(path) != "lab-index.html" || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 16384 {
			t.Fatal("invalid isolated private index copy")
		}
		page, e = os.ReadFile(path)
		if e != nil || int64(len(page)) != info.Size() {
			t.Fatal("could not read isolated private index copy")
		}
		sum := sha256.Sum256(page)
		pageDigest = hex.EncodeToString(sum[:])
	}
	var receipts atomic.Int32
	var journal []splitReceipt
	var journalMu sync.Mutex
	var trace func(*http.Request) (string, bool)
	if page != nil {
		trace = splitTrace
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if page != nil {
			id, ok := splitTrace(r)
			if !ok {
				http.Error(w, "missing request ID", http.StatusBadRequest)
				return
			}
			journalMu.Lock()
			if len(journal) >= 128 {
				journalMu.Unlock()
				http.Error(w, "lab receipt limit", http.StatusServiceUnavailable)
				return
			}
			journal = append(journal, splitReceipt{id, time.Now().UTC()})
			journalMu.Unlock()
			receipts.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Length", strconv.Itoa(len(page)))
			_, _ = w.Write(page)
			return
		}
		if receipts.Add(1) == 1 {
			_, _ = io.WriteString(w, "NBSR-DUMMY-APP")
			return
		}
		w.Header().Set("Content-Length", "2")
		_, _ = io.WriteString(w, "P")
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	defer app.Close()
	gateway, err := bindLiveGatewayAt(ctx, gate, netip.MustParseAddrPort(p.bind), server, [32]byte(issuer), netip.MustParseAddrPort(app.Listener.Addr().String()), trace)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := gateway.close(); e != nil {
			t.Error(e)
		}
	}()
	write(splitPairMsg{Op: "ready", Server: server.Certificate[0], Issuer: issuer, Installation: install, PageDigest: pageDigest})
	var pending *liveLabPairing
	state := "absent"
	for {
		m := next()
		switch m.Op {
		case "submit":
			if state != "absent" || m.Pair == nil {
				t.Fatal("unexpected submission")
			}
			pending, err = acceptSplitPair(time.Now(), install, *m.Pair)
			if err != nil {
				t.Fatal("invalid enrollment proof", err)
			}
			state = "pending"
			write(splitPairMsg{Op: "pending"})
		case "approve":
			if state != "pending" || !pending.approve(time.Now(), install, m.Code) {
				write(splitPairMsg{Op: "pair_rejected"})
				continue
			}
			state = "enrolled"
			write(splitPairMsg{Op: "enrolled_no_access"})
		case "grant":
			if state != "enrolled" || m.Service != serviceName {
				write(splitPairMsg{Op: "grant_rejected"})
				continue
			}
			epoch := uint64(time.Now().Unix())
			pin, grant, err := issueIngressWithFixtureSigner(epoch, pending.proof[:], 180, signer)
			if err != nil {
				t.Fatal(err)
			}
			snap.Revision++
			snap.Routes = []liveBinding{{Leaf: pending.leaf, Proof: pending.proof, Digest: pin.digest}}
			apply()
			state = "granted"
			write(splitPairMsg{Op: "grant", Service: serviceName, Grant: grant, Epoch: epoch, At: time.Now().UTC(), Revision: snap.Revision})
		case "revoke":
			if state != "granted" {
				t.Fatal("unexpected revoke")
			}
			snap.Revision++
			snap.Routes = nil
			apply()
			state = "revoked"
			write(splitPairMsg{Op: "revoked", At: time.Now().UTC(), Revision: snap.Revision})
		case "receipts":
			journalMu.Lock()
			write(splitPairMsg{Op: "receipts", Receipts: receipts.Load(), Audit: journal})
			journalMu.Unlock()
		case "exit":
			return
		default:
			t.Fatal("unknown admin operation")
		}
	}
}
func TestSplitAuditRequestID(t *testing.T) {
	for _, c := range []struct {
		id    string
		valid bool
	}{
		{"0123456789abcdef0123456789abcdef", true},
		{"", false}, {"0123456789abcdef0123456789abcdeF", false},
		{"0123456789abcdef0123456789abcdeg", false},
		{"0123456789abcdef\r\nOther: evil", false},
	} {
		if splitRequestIDValid(c.id) != c.valid {
			t.Fatalf("unexpected request id validity: %q", c.id)
		}
	}
}
