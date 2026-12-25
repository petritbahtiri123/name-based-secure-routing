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
	"fmt"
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
	"nbsr.local/interop/nbsr-go-peer/internal/streamowner"
)

const splitMultiWorkerPage = "NBSR MULTI-CLIENT SYNTHETIC PAGE"
const splitMultiWorkerMaxCommands = 256
const splitMultiWorkerMaxReceipts = 128

type splitMultiWorkerConfig struct {
	loopback, renewal bool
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
	renewal := getenv("NBSR_MULTI_LAB_RENEWAL")
	if renewal != "" && (renewal != "1" || !p.loopback) {
		return splitMultiWorkerConfig{}, errLiveLab
	}
	p.renewal = renewal == "1"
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
	create := newSplitMultiAuthority
	if placement.renewal {
		create = newSplitMultiRenewalAuthority
	}
	authority, err := create(time.Now(), randomFixtureID(), placement.capacity, placement.pending, t.TempDir())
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
	if placement.renewal {
		control := httptest.NewUnstartedServer(authority.renewalHTTP())
		control.EnableHTTP2 = true
		base := &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, SessionTicketsDisabled: true, NextProtos: []string{"h2"}}
		control.TLS = base.Clone()
		control.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			authority.mu.Lock()
			defer authority.mu.Unlock()
			if !authority.expireLocked(time.Now()) {
				return nil, errLiveLab
			}
			roots := x509.NewCertPool()
			for _, g := range authority.grants {
				cert, err := x509.ParseCertificate(g.binding.Leaf)
				if err != nil {
					return nil, errLiveLab
				}
				roots.AddCert(cert)
			}
			config := base.Clone()
			config.ClientCAs = roots
			return config, nil
		}
		control.StartTLS()
		defer control.Close()
		ready.RenewalURL = control.URL + "/reauthorize"
		ready.Operator = authority.operator.Public().(ed25519.PublicKey)
	}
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
			authority.mu.Lock()
			r.Revision = authority.revision
			authority.mu.Unlock()
			pipe.send(t, r)
		case "pulse":
			if !authority.hasRevokedDevice() {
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
			authority.mu.Lock()
			r.Revision = authority.revision
			authority.mu.Unlock()
			pipe.send(t, r)
		case "grant":
			if placement.renewal {
				ttl, valid := splitMultiTTL(m.TTLSeconds)
				if !valid || m.Device == "" || m.Code != "" || m.Pair != nil || m.Capability != "" || m.Group != "" || m.ApprovalFingerprint != "" {
					pipe.send(t, splitMultiIPCOp("rejected"))
					continue
				}
				now := time.Now()
				revision, expiry, err := authority.grantRenewalEntitlement(now, m.Device, m.Service, placement.lifetime, ttl)
				if err != nil {
					pipe.send(t, splitMultiIPCOp("rejected"))
					continue
				}
				pipe.send(t, splitMultiIPC{splitMultiReply: splitMultiReply{splitPairMsg: splitPairMsg{Op: "grant_applied", Service: m.Service, Revision: revision, At: now.UTC()}, Device: m.Device, GrantExpires: expiry}})
				continue
			}
			fallthrough
		default:
			r := authority.dispatch(time.Now(), splitMultiCommand{Op: m.Op, Device: m.Device, Code: m.Code, Service: m.Service, Capability: m.Capability, Pair: m.Pair, ApprovalFingerprint: m.ApprovalFingerprint, TTLSeconds: m.TTLSeconds, Group: m.Group})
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

var errRenewalLabStreamDenied = errors.New("renewable lab stream explicitly denied")

type renewalLabWorkerChannel struct {
	peer      *TransportSession
	channel   *ServiceChannel
	scheduler *renewalLabClient
	nextSlot  uint8
}

func (c *renewalLabWorkerChannel) close() { c.scheduler.close(); _ = c.peer.Close() }
func (c *renewalLabWorkerChannel) proof() string {
	session, channel := c.peer.config.SessionID, c.channel.ChannelID()
	h := sha256.New()
	h.Write(session[:])
	h.Write(channel[:])
	return hex.EncodeToString(h.Sum(nil))
}

type renewalLabAdmissionWire struct {
	*quic.Stream
	decision byte
	received bool
}

func (w *renewalLabAdmissionWire) Read(b []byte) (int, error) {
	n, err := w.Stream.Read(b)
	if n > 0 && !w.received {
		w.decision = b[0]
		w.received = true
	}
	return n, err
}
func (c *renewalLabWorkerChannel) open(ctx context.Context, id string) (*splitMultiActiveStream, error) {
	if c.nextSlot >= renewalLabSlots {
		return nil, errLiveLab
	}
	// The worker's request pipe is serial. Slot reservation is monotone;
	// failed opens consume the slot, and there is no implicit refill.
	slot := c.nextSlot
	c.nextSlot++
	var raw *quic.Stream
	var admitted *renewalLabAdmissionWire
	_, err := streamowner.Admit(ctx, streamowner.ProfileID, func(openCtx context.Context) (streamowner.Wire, uint64, error) {
		candidate, e := c.channel.OpenApplication(openCtx)
		if e != nil {
			return nil, 0, e
		}
		var ok bool
		raw, ok = candidate.(*quic.Stream)
		if !ok {
			_ = candidate.Close()
			return nil, 0, errLiveLab
		}
		deadline, ok := openCtx.Deadline()
		if !ok || raw.SetDeadline(minTimeRenewal(deadline, time.Now().Add(3*time.Second))) != nil {
			raw.CancelRead(0)
			raw.CancelWrite(0)
			return nil, 0, errLiveLab
		}
		admitted = &renewalLabAdmissionWire{Stream: raw}
		return admitted, uint64(raw.StreamID()), nil
	}, c.channel.ChannelID(), 1, 1, slot)
	if err != nil {
		if raw != nil {
			raw.CancelRead(0)
			raw.CancelWrite(0)
		}
		if errors.Is(err, streamowner.ErrCreditRejected) && admitted != nil && admitted.received && admitted.decision == 1 {
			return nil, errRenewalLabStreamDenied
		}
		return nil, err
	}
	success := false
	defer func() {
		if !success {
			raw.CancelRead(0)
			raw.CancelWrite(0)
		}
	}()
	deadline, ok := ctx.Deadline()
	if !ok || raw.SetDeadline(deadline) != nil {
		return nil, errLiveLab
	}
	if _, err = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %s\r\n\r\n", serviceName, id); err != nil {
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
	return &splitMultiActiveStream{peer: c.peer, channel: c.channel, stream: raw, body: response.Body}, nil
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
	if placement.renewal != (ready.RenewalURL != "" && len(ready.Operator) == 32) || (!placement.renewal && (ready.RenewalURL != "" || len(ready.Operator) != 0)) {
		t.Fatal("renewal profile mismatch")
	}
	pipe.send(t, splitMultiIPCOp("client_ready"))
	var active *splitMultiActiveStream
	var shared *renewalLabWorkerChannel
	attemptedChannel := false
	closeActive := func() {
		if active != nil {
			if shared != nil {
				_ = active.body.Close()
				if stream, ok := active.stream.(*quic.Stream); ok {
					stream.CancelRead(0)
				}
			} else {
				active.close()
			}
			active = nil
		}
	}
	defer func() {
		closeActive()
		if shared != nil {
			shared.close()
		}
	}()
	openShared := func(openCtx context.Context) (*renewalLabWorkerChannel, error) {
		if shared != nil {
			return shared, nil
		}
		if attemptedChannel || client.client == nil {
			return nil, errLiveLab
		}
		attemptedChannel = true
		endpoint := *client.client.Transport
		endpoint.policy.now = uint64(time.Now().Unix())
		peer, channel, e := endpoint.dial(openCtx)
		if e != nil {
			return nil, e
		}
		scheduler, e := startRenewalLabClient(ctx, ready.RenewalURL, cert, client.tls, client.proof, ed25519.PublicKey(ready.Operator), ed25519.PublicKey(ready.Issuer), ready.Installation, peer, channel, endpoint.wire)
		if e != nil {
			_ = peer.Close()
			return nil, e
		}
		shared = &renewalLabWorkerChannel{peer: peer, channel: channel, scheduler: scheduler}
		return shared, nil
	}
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
			var body []byte
			var err error
			if placement.renewal {
				channel, e := openShared(req)
				err = e
				if e == nil {
					stream, e := channel.open(req, m.RequestID)
					err = e
					if e == nil {
						body, err = io.ReadAll(io.LimitReader(stream.body, 8193))
						_ = stream.body.Close()
						if len(body) > 8192 {
							err = errLiveLab
						}
					}
				}
			} else {
				body, err = splitFetch(req, client.client, m.RequestID)
			}
			expired := req.Err() != nil
			cancel()
			if err != nil {
				if !expired && (splitMultiWorkerAuthDenied(err) || errors.Is(err, errRenewalLabStreamDenied)) {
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
			if shared != nil {
				r.ChannelProof = shared.proof()
			}
			pipe.send(t, r)
		case "hold":
			if active != nil || client.client == nil || !splitRequestIDValid(m.RequestID) || m.RequestID[0] != '0' {
				pipe.send(t, unavailable)
				continue
			}
			if placement.renewal {
				channel, e := openShared(ctx)
				err = e
				if e == nil {
					active, err = channel.open(ctx, m.RequestID)
				}
			} else {
				active, err = splitMultiOpen(ctx, client.client, m.RequestID)
			}
			if err != nil {
				pipe.send(t, unavailable)
				continue
			}
			splitMultiWorkerReadDeadline(active)
			var first [1]byte
			if _, err = io.ReadFull(active.body, first[:]); err != nil || first[0] != 'P' {
				closeActive()
				pipe.send(t, unavailable)
				continue
			}
			r := splitMultiIPCOp("held")
			r.StreamProof = splitMultiWorkerStreamProof(active)
			if shared != nil {
				r.ChannelProof = shared.proof()
			}
			pipe.send(t, r)
		case "renewal_status":
			if shared == nil || active == nil {
				pipe.send(t, unavailable)
				continue
			}
			gen, rev, deadline, live := shared.scheduler.snapshot()
			if !live || gen < 2 {
				pipe.send(t, unavailable)
				continue
			}
			r := splitMultiIPCOp("renewed")
			r.Revision, r.RenewalGeneration, r.RenewalDeadline = rev, gen, deadline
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
			closeActive()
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
			closeActive()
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
