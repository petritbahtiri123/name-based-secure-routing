//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// Private, bounded synthetic child bootstrap. Only test-generated ephemeral
// keys cross the owned stdin pipe; never log or persist raw signing material.
// The protected key provider was separately proven in the source module.
import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"
)

const coldWorkerEnv = "NBSR_SYNTHETIC_COLD_GATE_WORKER"
const coldWorkerMax = 128 << 10

type coldWorkerStart struct {
	Journal, Floor, Origin                   string
	Anchor                                   coldRestartPin
	ReceiptKey, ServerCertificate, ServerKey []byte
}
type coldWorkerRequest struct {
	Op              string
	Snapshot        liveSnapshot
	Binding         liveBinding
	Wire, Signature []byte
}
type coldWorkerReply struct {
	OK        bool
	Address   string
	PID       int
	Challenge [16]byte
	Proof     coldFreshAdmissionProof
	Pin       coldRestartPin
}

func coldWorkerRead(s *bufio.Scanner, out any) error {
	if !s.Scan() {
		return errLiveLab
	}
	return json.Unmarshal(s.Bytes(), out)
}
func coldWorkerWrite(w io.Writer, v any) error {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > coldWorkerMax-1 {
		return errLiveLab
	}
	defer clear(raw)
	n, e := w.Write(raw)
	if e != nil || n != len(raw) {
		return errLiveLab
	}
	n, e = w.Write([]byte{'\n'})
	if e != nil || n != 1 {
		return errLiveLab
	}
	return nil
}
func TestColdRestartGatewayWorker(t *testing.T) {
	if os.Getenv(coldWorkerEnv) != "1" {
		t.Skip("worker only")
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), coldWorkerMax)
	var start coldWorkerStart
	if coldWorkerRead(scanner, &start) != nil || len(start.ReceiptKey) != ed25519.PrivateKeySize || len(start.ServerKey) != ed25519.PrivateKeySize {
		t.Fatal("invalid lab bootstrap")
	}
	defer clear(start.ReceiptKey)
	defer clear(start.ServerKey)
	origin, e := netip.ParseAddrPort(start.Origin)
	if e != nil || !origin.Addr().IsLoopback() {
		t.Fatal("non-loopback origin")
	}
	cert, e := x509.ParseCertificate(start.ServerCertificate)
	if e != nil {
		t.Fatal("invalid lab certificate")
	}
	server := tls.Certificate{Certificate: [][]byte{start.ServerCertificate}, PrivateKey: ed25519.PrivateKey(start.ServerKey), Leaf: cert}
	scope := (ingressPolicy{}).routeScope()
	gate := &liveLabGate{installation: start.Anchor.Installation, operator: start.Anchor.Operator[:], floor: start.Floor, capacity: 4, commissioned: &scope}
	if _, e = gate.enablePinnedWithdrawalReceipts(start.ReceiptKey, start.Anchor.ReceiptPin); e != nil {
		t.Fatal("invalid receipt signer")
	}
	clear(start.ReceiptKey)
	defer clear(gate.withdrawalSigner)
	if e = gate.restoreColdJournal(start.Journal, start.Anchor); e != nil {
		t.Fatal("cold checkpoint rejected")
	}
	gw, e := bindLiveGatewayAt(t.Context(), gate, netip.MustParseAddrPort("127.0.0.1:0"), server, start.Anchor.Issuer, origin, nil)
	if e != nil {
		t.Fatal("lab listener failed")
	}
	closed := false
	defer func() {
		if !closed {
			_ = gw.close()
		}
	}()
	if coldWorkerWrite(os.Stdout, coldWorkerReply{OK: true, Address: gw.listener.Addr().String(), PID: os.Getpid(), Challenge: gate.coldRecoveryChallenge()}) != nil {
		t.Fatal("bootstrap response failed")
	}
	for i := 0; i < 32; i++ {
		var req coldWorkerRequest
		if coldWorkerRead(scanner, &req) != nil {
			t.Fatal("invalid worker request")
		}
		var reply coldWorkerReply
		switch req.Op {
		case "apply":
			reply.OK = gate.apply(req.Snapshot, req.Signature) == nil
		case "prepare":
			reply.OK = gate.prepareColdAdmission(req.Binding, req.Wire, req.Signature) == nil
		case "proof":
			reply.Proof, e = gate.coldAdmissionProof(req.Binding)
			reply.OK = e == nil
		case "pin":
			reply.Pin, e = gate.coldPin()
			reply.OK = e == nil
		case "close":
			if e = gw.close(); e != nil {
				t.Fatal("worker listener cleanup failed")
			}
			closed = true
			if coldWorkerWrite(os.Stdout, coldWorkerReply{OK: true}) != nil {
				t.Fatal("worker close response failed")
			}
			return
		default:
			t.Fatal("unknown worker request")
		}
		clear(req.Wire)
		if coldWorkerWrite(os.Stdout, reply) != nil {
			t.Fatal("worker response failed")
		}
	}
	t.Fatal("worker request bound")
}

type coldRestartChild struct {
	cmd       *exec.Cmd
	in        io.WriteCloser
	scanner   *bufio.Scanner
	address   string
	challenge [16]byte
	closed    bool
}

func startColdRestartWorker(t *testing.T, ctx context.Context, start coldWorkerStart) *coldRestartChild {
	t.Helper()
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestColdRestartGatewayWorker$", "-test.count=1")
	dir := ownedWirepeerTestDir(t)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TMPDIR=" + dir, "TEMP=" + dir, "TMP=" + dir, coldWorkerEnv + "=1", "GORACE=atexit_sleep_ms=0"}
	if win := os.Getenv("SystemRoot"); win != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+win)
	}
	cmd.WaitDelay = time.Second
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	cmd.Stderr = io.Discard
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	c := &coldRestartChild{cmd: cmd, in: in, scanner: bufio.NewScanner(out)}
	c.scanner.Buffer(make([]byte, 4096), coldWorkerMax)
	t.Cleanup(func() {
		if !c.closed {
			_ = c.in.Close()
			_ = c.cmd.Process.Kill()
			_ = c.cmd.Wait()
			c.closed = true
		}
	})
	if coldWorkerWrite(in, start) != nil {
		t.Fatal("worker bootstrap write failed")
	}
	var ready coldWorkerReply
	if coldWorkerRead(c.scanner, &ready) != nil || !ready.OK || ready.PID == 0 || ready.PID == os.Getpid() || ready.Challenge == ([16]byte{}) {
		t.Fatal("independent gateway startup failed")
	}
	addr, e := netip.ParseAddrPort(ready.Address)
	if e != nil || !addr.Addr().IsLoopback() {
		t.Fatal("invalid worker listener")
	}
	c.address, c.challenge = ready.Address, ready.Challenge
	return c
}
func (c *coldRestartChild) call(req coldWorkerRequest) (coldWorkerReply, error) {
	var reply coldWorkerReply
	if c.closed || coldWorkerWrite(c.in, req) != nil || coldWorkerRead(c.scanner, &reply) != nil {
		return reply, io.ErrUnexpectedEOF
	}
	if !reply.OK {
		return reply, errLiveLab
	}
	return reply, nil
}
func (c *coldRestartChild) apply(s liveSnapshot, sig []byte) error {
	_, e := c.call(coldWorkerRequest{Op: "apply", Snapshot: s, Signature: sig})
	return e
}
func (c *coldRestartChild) prepare(b liveBinding, wire, sig []byte) error {
	_, e := c.call(coldWorkerRequest{Op: "prepare", Binding: b, Wire: wire, Signature: sig})
	return e
}
func (c *coldRestartChild) proof(b liveBinding) (coldFreshAdmissionProof, error) {
	r, e := c.call(coldWorkerRequest{Op: "proof", Binding: b})
	return r.Proof, e
}
func (c *coldRestartChild) pin() (coldRestartPin, error) {
	r, e := c.call(coldWorkerRequest{Op: "pin"})
	return r.Pin, e
}
func (c *coldRestartChild) close(t *testing.T) {
	t.Helper()
	if c.closed {
		return
	}
	if _, e := c.call(coldWorkerRequest{Op: "close"}); e != nil {
		t.Error("cold worker shutdown not acknowledged")
	}
	_ = c.in.Close()
	if e := c.cmd.Wait(); e != nil {
		t.Error("cold worker exit failed")
	}
	c.closed = true
}
