//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// Opt-in test-binary worker for the multi-device localhost laboratory. No
// production entry point or public admin listener. The legacy worker is unchanged.
import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

const splitMultiWorkerPage = "NBSR MULTI-CLIENT SYNTHETIC PAGE"
const splitMultiWorkerMaxCommands = 256
const splitMultiWorkerMaxReceipts = 128

type splitMultiWorkerConfig struct {
	loopback          bool
	bind, dial        string
	capacity, pending int
	lifetime          time.Duration
}

// Private routed mode is an explicit lab profile, never an automatic fallback.
// Reuse the existing private-DNAT scope validator. Parsing does not bind.
func splitMultiWorkerPlacement(getenv func(string) string) (splitMultiWorkerConfig, error) {
	loop, private := getenv("NBSR_MULTI_LAB_LOOPBACK"), getenv("NBSR_MULTI_LAB_PRIVATE")
	if (loop != "1" || private != "") && (private != "1" || loop != "") {
		return splitMultiWorkerConfig{}, errLiveLab
	}
	p := splitMultiWorkerConfig{loopback: loop == "1", capacity: 4, pending: 2, lifetime: 20 * time.Second}
	for _, option := range []struct {
		key string
		to  *int
	}{{"NBSR_MULTI_LAB_CAPACITY", &p.capacity}, {"NBSR_MULTI_LAB_PENDING", &p.pending}} {
		if value := getenv(option.key); value != "" {
			n, e := strconv.Atoi(value)
			if e != nil || strconv.Itoa(n) != value || n < 2 || n > splitMultiMaxDevices {
				return splitMultiWorkerConfig{}, errLiveLab
			}
			*option.to = n
		}
	}
	if p.pending > p.capacity {
		return splitMultiWorkerConfig{}, errLiveLab
	}
	bind, dial := getenv("S11_HOME_LISTEN"), getenv("S11_HOME_DIAL")
	if p.loopback {
		if bind != "" || dial != "" {
			return splitMultiWorkerConfig{}, errLiveLab
		}
		p.bind = "127.0.0.1:0"
		return p, nil
	}
	validated, e := selectiveHomePlacement("private-dnat", bind, dial, "127.0.0.1:19081")
	if e != nil {
		return splitMultiWorkerConfig{}, e
	}
	p.bind, p.dial = validated.bind, dial
	p.lifetime = 9*time.Minute + 55*time.Second
	return p, nil
}

type splitMultiWorkerPipe struct {
	scanner   *bufio.Scanner
	encoder   *json.Encoder
	remaining int
}

func newSplitMultiWorkerPipe(in io.Reader, out io.Writer) *splitMultiWorkerPipe {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 4096), 32768)
	return &splitMultiWorkerPipe{scanner: scanner, encoder: json.NewEncoder(out), remaining: splitMultiWorkerMaxCommands}
}
func (p *splitMultiWorkerPipe) read() (splitMultiIPC, error) {
	if p.remaining <= 0 || !p.scanner.Scan() {
		return splitMultiIPC{}, io.EOF
	}
	p.remaining--
	d := json.NewDecoder(bytes.NewReader(p.scanner.Bytes()))
	d.DisallowUnknownFields()
	var m splitMultiIPC
	if err := d.Decode(&m); err != nil {
		return splitMultiIPC{}, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return splitMultiIPC{}, errLiveLab
	}
	return m, nil
}
func (p *splitMultiWorkerPipe) send(t *testing.T, m splitMultiIPC) {
	t.Helper()
	if err := p.encoder.Encode(m); err != nil {
		t.Fatal("private worker response failed")
	}
}
func (p *splitMultiWorkerPipe) next(t *testing.T) (splitMultiIPC, bool) {
	t.Helper()
	m, err := p.read()
	if errors.Is(err, io.EOF) {
		return splitMultiIPC{}, false
	}
	if err != nil {
		p.send(t, splitMultiIPCOp("unavailable"))
		return splitMultiIPC{}, true
	}
	return m, true
}

type splitMultiWorkerOrigin struct {
	mu       sync.Mutex
	receipts []splitReceipt
	seen     map[string]bool
	held     map[string]chan string
}

func (o *splitMultiWorkerOrigin) serve(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-NBSR-Lab-Request-ID")
	if !splitRequestIDValid(id) || (id[0] != '0' && id[0] != 'f') {
		http.Error(w, "lab request unavailable", http.StatusBadRequest)
		return
	}
	o.mu.Lock()
	if len(o.receipts) >= splitMultiWorkerMaxReceipts || o.seen[id] {
		o.mu.Unlock()
		http.Error(w, "lab receipt unavailable", http.StatusTooManyRequests)
		return
	}
	o.seen[id] = true
	o.receipts = append(o.receipts, splitReceipt{ID: id, At: time.Now().UTC()})
	if id[0] == 'f' {
		o.mu.Unlock()
		_, _ = io.WriteString(w, splitMultiWorkerPage)
		return
	}
	release := make(chan string, 1)
	o.held[id] = release
	o.mu.Unlock()
	defer func() { o.mu.Lock(); delete(o.held, id); o.mu.Unlock() }()
	w.Header().Set("Content-Length", "17")
	_, _ = io.WriteString(w, "P")
	w.(http.Flusher).Flush()
	select {
	case value := <-release:
		_, _ = io.WriteString(w, value)
	case <-r.Context().Done():
	}
}
func (o *splitMultiWorkerOrigin) pulse(id string) (string, error) {
	var fresh [8]byte
	if _, err := rand.Read(fresh[:]); err != nil {
		return "", err
	}
	value := hex.EncodeToString(fresh[:])
	digest := sha256.Sum256([]byte(value))
	o.mu.Lock()
	defer o.mu.Unlock()
	release := o.held[id]
	if release == nil {
		return "", errLiveLab
	}
	select {
	case release <- value:
		delete(o.held, id)
		return hex.EncodeToString(digest[:]), nil
	default:
		return "", errLiveLab
	}
}
func (o *splitMultiWorkerOrigin) audit() []splitReceipt {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]splitReceipt(nil), o.receipts...)
}
func splitMultiWorkerAdmin(t *testing.T, ctx context.Context, pipe *splitMultiWorkerPipe, placement splitMultiWorkerConfig) {
	authority, err := newSplitMultiAuthority(time.Now(), randomFixtureID(), placement.capacity, placement.pending, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server, err := fixtureLeafUntil(ingressName, x509.ExtKeyUsageServerAuth, placement.lifetime+time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	o := &splitMultiWorkerOrigin{seen: make(map[string]bool), held: make(map[string]chan string)}
	origin := httptest.NewServer(http.HandlerFunc(o.serve))
	defer origin.Close()
	issuer := authority.issuer.Public().(ed25519.PublicKey)
	gateway, err := bindLiveGatewayAt(ctx, authority.gate, netip.MustParseAddrPort(placement.bind), server, [32]byte(issuer), netip.MustParseAddrPort(origin.Listener.Addr().String()), splitTrace)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := gateway.close(); err != nil {
			t.Error("gateway cleanup failed", err)
		}
	}()
	instance := sha256.Sum256(server.Certificate[0])
	page := sha256.Sum256([]byte(splitMultiWorkerPage))
	ready := splitMultiIPCOp("ready")
	ready.Server = server.Certificate[0]
	ready.Issuer = issuer
	ready.Installation = authority.registry.installation
	ready.PageDigest = hex.EncodeToString(page[:])
	ready.Endpoint = gateway.listener.Addr().String()
	if !placement.loopback {
		ready.Endpoint = placement.dial
	}
	ready.Instance = hex.EncodeToString(instance[:])
	pipe.send(t, ready)
	for ctx.Err() == nil {
		m, ok := pipe.next(t)
		if !ok {
			return
		}
		if m.Op == "" {
			continue
		}
		switch m.Op {
		case "exit":
			pipe.send(t, splitMultiIPCOp("bye"))
			return
		case "receipts":
			r := splitMultiIPCOp("receipts")
			r.Audit = o.audit()
			r.Receipts = int32(len(r.Audit))
			r.Instance = ready.Instance
			r.Revision = authority.revision
			pipe.send(t, r)
		case "pulse":
			if authority.revision < 4 {
				pipe.send(t, splitMultiIPCOp("unavailable"))
				continue
			}
			digest, err := o.pulse(m.RequestID)
			if err != nil {
				pipe.send(t, splitMultiIPCOp("unavailable"))
				continue
			}
			r := splitMultiIPCOp("pulsed")
			r.Digest = digest
			r.Instance = ready.Instance
			r.Revision = authority.revision
			pipe.send(t, r)
		default:
			r := authority.dispatch(time.Now(), splitMultiCommand{Op: m.Op, Device: m.Device, Code: m.Code, Service: m.Service, Capability: m.Capability, Pair: m.Pair})
			pipe.send(t, splitMultiIPC{splitMultiReply: r})
		}
	}
}

func splitMultiWorkerStreamProof(active *splitMultiActiveStream) string {
	h := sha256.New()
	session := active.peer.config.SessionID
	channel := active.channel.ChannelID()
	var stream [8]byte
	binary.BigEndian.PutUint64(stream[:], uint64(active.stream.StreamID()))
	h.Write(session[:])
	h.Write(channel[:])
	h.Write(stream[:])
	return hex.EncodeToString(h.Sum(nil))
}
func splitMultiWorkerReadDeadline(active *splitMultiActiveStream) {
	if raw, ok := active.stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	}
}
func splitMultiWorkerAuthDenied(err error) bool {
	var auth *quic.TransportError
	if errors.As(err, &auth) && auth.Remote {
		switch uint64(auth.ErrorCode) {
		case 0x12a, 0x12b, 0x12c, 0x12d, 0x12e, 0x130, 0x174:
			return true
		}
	}
	return false
}
func splitMultiWorkerClient(t *testing.T, ctx context.Context, pipe *splitMultiWorkerPipe, placement splitMultiWorkerConfig) {
	ready, ok := pipe.next(t)
	if !ok || ready.Op != "ready" {
		t.Fatal("private bootstrap absent")
	}
	addr, err := netip.ParseAddrPort(ready.Endpoint)
	if err != nil || addr.Port() == 0 || len(ready.Issuer) != 32 || ready.Installation == ([16]byte{}) ||
		(placement.loopback && addr.Addr() != netip.MustParseAddr("127.0.0.1")) || (!placement.loopback && ready.Endpoint != placement.dial) {
		t.Fatal("private loopback bootstrap rejected")
	}
	cert, err := x509.ParseCertificate(ready.Server)
	if err != nil || cert.VerifyHostname(ingressName) != nil {
		t.Fatal("gateway certificate not verified")
	}
	client, err := makeLiveClientUntil(t.TempDir(), "device", tls.Certificate{Certificate: [][]byte{ready.Server}}, placement.lifetime+time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	client.ready.Endpoint = ready.Endpoint
	pipe.send(t, splitMultiIPCOp("client_ready"))
	var active *splitMultiActiveStream
	defer func() {
		if active != nil {
			active.close()
		}
	}()
	paired := false
	for ctx.Err() == nil {
		m, ok := pipe.next(t)
		if !ok {
			return
		}
		if m.Op == "" {
			continue
		}
		unavailable := splitMultiIPCOp("unavailable")
		switch m.Op {
		case "exit":
			pipe.send(t, splitMultiIPCOp("bye"))
			return
		case "probe":
			if err := splitMultiDeniedTLS(ctx, client); err != nil {
				pipe.send(t, unavailable)
			} else {
				pipe.send(t, splitMultiIPCOp("denied"))
			}
		case "pair":
			if paired {
				pipe.send(t, unavailable)
				continue
			}
			p, code, err := newLiveLabPairingUntil(time.Now(), ready.Installation, client, 2*time.Minute)
			if err != nil {
				pipe.send(t, unavailable)
				continue
			}
			paired = true
			r := splitMultiIPCOp("pair")
			r.Code = code
			r.Pair = &splitPairWire{p.leaf, p.proof, p.challenge, p.codeHash, p.signature, p.created, p.expires}
			pipe.send(t, r)
		case "grant":
			if !paired || client.client != nil || m.Service != serviceName || m.Epoch == 0 || len(m.Grant) == 0 || len(m.Grant) > 4096 || m.Device == "" {
				pipe.send(t, unavailable)
				continue
			}
			pub := client.public()
			pin := ingressPolicy{now: m.Epoch, issuer: ed25519.PublicKey(ready.Issuer), proof: pub[:], digest: sha256.Sum256(m.Grant)}
			client.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: serviceName}, Transport: &roadmapEndpoint{scope: pin.routeScope(), ready: client.ready, policy: pin, wire: m.Grant, proof: client.proof, cert: client.tls.Leaf}}
			pipe.send(t, splitMultiIPCOp("grant_loaded"))
		case "fetch":
			if !splitRequestIDValid(m.RequestID) || m.RequestID[0] != 'f' {
				pipe.send(t, unavailable)
				continue
			}
			if client.client == nil {
				if splitMultiDeniedTLS(ctx, client) == nil {
					pipe.send(t, splitMultiIPCOp("denied"))
				} else {
					pipe.send(t, unavailable)
				}
				continue
			}
			req, cancel := context.WithTimeout(ctx, 4*time.Second)
			body, err := splitFetch(req, client.client, m.RequestID)
			expired := req.Err() != nil
			cancel()
			if err != nil {
				if !expired && splitMultiWorkerAuthDenied(err) {
					pipe.send(t, splitMultiIPCOp("denied"))
				} else {
					pipe.send(t, unavailable)
				}
				continue
			}
			digest := sha256.Sum256(body)
			if hex.EncodeToString(digest[:]) != ready.PageDigest {
				pipe.send(t, unavailable)
				continue
			}
			r := splitMultiIPCOp("page")
			r.Digest = ready.PageDigest
			r.Body = body // only after digest verification of the synthetic service
			pipe.send(t, r)
		case "hold":
			if active != nil || client.client == nil || !splitRequestIDValid(m.RequestID) || m.RequestID[0] != '0' {
				pipe.send(t, unavailable)
				continue
			}
			active, err = splitMultiOpen(ctx, client.client, m.RequestID)
			if err != nil {
				pipe.send(t, unavailable)
				continue
			}
			splitMultiWorkerReadDeadline(active)
			var first [1]byte
			if _, err = io.ReadFull(active.body, first[:]); err != nil || first[0] != 'P' {
				active.close()
				active = nil
				pipe.send(t, unavailable)
				continue
			}
			r := splitMultiIPCOp("held")
			r.StreamProof = splitMultiWorkerStreamProof(active)
			pipe.send(t, r)
		case "reset":
			if active == nil {
				pipe.send(t, unavailable)
				continue
			}
			splitMultiWorkerReadDeadline(active)
			var one [1]byte
			n, err := active.body.Read(one[:])
			var reset *quic.StreamError
			confirmed := n == 0 && errors.As(err, &reset) && reset.Remote && reset.ErrorCode == 0
			active.close()
			active = nil
			if confirmed {
				pipe.send(t, splitMultiIPCOp("reset_confirmed"))
			} else {
				pipe.send(t, unavailable)
			}
		case "progress":
			if active == nil {
				pipe.send(t, unavailable)
				continue
			}
			splitMultiWorkerReadDeadline(active)
			data, err := io.ReadAll(io.LimitReader(active.body, 17))
			proof := splitMultiWorkerStreamProof(active)
			active.close()
			active = nil
			if err != nil || len(data) != 16 {
				pipe.send(t, unavailable)
				continue
			}
			digest := sha256.Sum256(data)
			r := splitMultiIPCOp("progress")
			r.StreamProof = proof
			r.Digest = hex.EncodeToString(digest[:])
			pipe.send(t, r)
		default:
			pipe.send(t, unavailable)
		}
	}
}
func TestMultiEnrollmentWorker(t *testing.T) {
	role := os.Getenv("NBSR_MULTI_LAB_ROLE")
	if role == "" {
		t.Skip("explicit private multi-worker fixture only")
	}
	placement, err := splitMultiWorkerPlacement(os.Getenv)
	if err != nil {
		t.Fatal("explicit scoped lab profile required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), placement.lifetime)
	defer cancel()
	pipe := newSplitMultiWorkerPipe(os.Stdin, os.Stdout)
	switch role {
	case "admin":
		splitMultiWorkerAdmin(t, ctx, pipe, placement)
	case "client":
		splitMultiWorkerClient(t, ctx, pipe, placement)
	default:
		t.Fatal("unknown private worker role")
	}
}
