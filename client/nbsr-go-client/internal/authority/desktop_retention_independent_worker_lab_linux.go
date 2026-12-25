//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const retentionIndependentProfile = "retention-independent-lab-v1"
const retentionIndependentMaxFrame = 32768

type retentionIndependentFrame struct {
	Seq     uint64
	Request retentionIndependentRequest
}
type retentionIndependentResponse struct {
	Seq   uint64
	Reply retentionIndependentReply
}

func writeRetentionIndependentFrame(out *os.File, v any) error {
	raw, e := json.Marshal(v)
	if e != nil || len(raw) >= retentionIndependentMaxFrame {
		return ErrInvalidAuthority
	}
	raw = append(raw, '\n')
	if e = out.SetWriteDeadline(time.Now().Add(retentionClockBudget)); e != nil {
		return e
	}
	n, e := out.Write(raw)
	if e == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return e
}

// Explicit trusted same-user lab role. Protected keys are opened once, before
// the ready acknowledgement; only control-plane operations use these pipes.
func RunRetentionIndependentLab(ctx context.Context, root, profile string, in, out *os.File) error {
	if ctx == nil || ctx.Err() != nil || profile != retentionIndependentProfile || commissionedPrivateDirectory(root) != nil || !commissionedPipe(in) || !commissionedPipe(out) {
		return ErrInvalidAuthority
	}
	a, e := in.Stat()
	if e != nil {
		return e
	}
	b, e := out.Stat()
	if e != nil || os.SameFile(a, b) {
		return ErrInvalidAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, commissionedSourceLabDuration)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { commissionedCloseFiles(in, out) })
	defer stop()
	reader := bufio.NewReaderSize(in, retentionIndependentMaxFrame)
	var cfg retentionAnchorConfig
	if e = readCommissionedGatewayValue(reader, &cfg, retentionIndependentMaxFrame); e != nil || !validRetentionConfig(cfg) {
		return ErrInvalidAuthority
	}
	keys := filepath.Join(root, "keys")
	if commissionedPrivateDirectory(keys) != nil {
		return ErrStoragePathRejected
	}
	anchorKey, e := OpenDesktopLabProtectedKey(filepath.Join(keys, "retention-anchor.key"), cfg.AnchorPin)
	if e != nil {
		return e
	}
	defer clear(anchorKey)
	clockKey, e := OpenDesktopLabProtectedKey(filepath.Join(keys, "retention-clock.key"), cfg.ClockPin)
	if e != nil {
		return e
	}
	defer clear(clockKey)
	if e = writeRetentionIndependentFrame(out, cfg); e != nil {
		return e
	}
	clock := func(c context.Context) (uint64, uint64, error) {
		if c.Err() != nil {
			return 0, 0, c.Err()
		}
		at := uint64(time.Now().Unix())
		return at, at + 1, nil
	}
	for seq := uint64(1); seq <= commissionedAdminMaxCommands; seq++ {
		if _, e = reader.Peek(1); e == io.EOF {
			return nil
		} else if e != nil {
			return e
		}
		var f retentionIndependentFrame
		if e = readCommissionedGatewayValue(reader, &f, retentionIndependentMaxFrame); e != nil || f.Seq != seq || f.Request.Config != cfg {
			return ErrInvalidAuthority
		}
		r, e := runRetentionIndependentWithKeys(ctx, root, f.Request, clock, anchorKey, clockKey)
		if e != nil {
			return e
		}
		if e = writeRetentionIndependentFrame(out, retentionIndependentResponse{Seq: seq, Reply: r}); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}

func validRetentionIndependentReply(cfg retentionAnchorConfig, r retentionIndependentReply) bool {
	if r.Anchor == ([32]byte{}) || r.Clock == ([32]byte{}) || !retentionRecordValid(cfg, r.Record) {
		return false
	}
	a, e := json.Marshal(r.Record)
	if e != nil || sha256.Sum256(a) != r.Anchor {
		return false
	}
	cr := r.ClockRecord
	s := cr.Body.Sample
	if cr.Body.Config != cfg || !retentionClockVerified(cfg, s, s.Challenge) || !ed25519.Verify(cfg.ClockPin[:], retentionDurableClockSigningBytes(cr.Body), cr.Signature[:]) {
		return false
	}
	wire, e := json.Marshal(cr)
	if e != nil || sha256.Sum256(wire) != r.Clock {
		return false
	}
	b := r.Record.Body
	if s.Challenge.SourceRevision != b.SourceRevision || s.Challenge.SourceCheckpoint != b.SourceCheckpoint {
		return false
	}
	if s == b.Clock {
		return r.Readback == (retentionFreshReadback{})
	}
	if r.Readback.Record != r.Record || r.Readback.Clock != s {
		return false
	}
	floor := SignedGenerationFloor{SourceOperator: cfg.SourceOperator, Profile: cfg.Profile, Generation: b.SourceRevision, Checkpoint: b.SourceCheckpoint, SignedEvidence: b.SourceSignature[:]}
	_, e = verifyRetentionFreshReadback(cfg, floor, r.Anchor, s.Challenge, r.Readback)
	return e == nil
}

// The controller owns the latest complete signed pair. Source-facing callers
// can submit a source floor and expected anchor, not a requested clock head.
type retentionIndependentClient struct {
	mu        sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	child     *commissionedRoleChild
	cfg       retentionAnchorConfig
	head      retentionIndependentReply
	closed    bool
	holder    *retentionPairHolder
	holderPin [32]byte
}

func startRetentionIndependentClient(ctx context.Context, w commissionedPinnedWorker, root string, cfg retentionAnchorConfig, previous retentionIndependentReply) (*retentionIndependentClient, error) {
	if ctx == nil || ctx.Err() != nil || commissionedPrivateDirectory(root) != nil || !validRetentionConfig(cfg) || (previous != (retentionIndependentReply{}) && !validRetentionIndependentReply(cfg, previous)) {
		return nil, ErrInvalidAuthority
	}
	bin, e := openCommissionedPinnedWorker(w, "independent")
	if e != nil {
		return nil, e
	}
	defer bin.Close()
	in, parentIn, e := os.Pipe()
	if e != nil {
		return nil, e
	}
	parentOut, out, e := os.Pipe()
	if e != nil {
		commissionedCloseFiles(in, parentIn)
		return nil, e
	}
	defer commissionedCloseFiles(in, out)
	cctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(cctx, "/proc/self/fd/3", "serve", retentionIndependentProfile)
	cmd.Dir = root
	cmd.Env = []string{}
	cmd.Stdin = in
	cmd.Stdout = out
	cmd.ExtraFiles = []*os.File{bin}
	if e = cmd.Start(); e != nil {
		cancel()
		commissionedCloseFiles(parentIn, parentOut)
		return nil, e
	}
	child := &commissionedRoleChild{cmd: cmd, in: parentIn, out: parentOut, reader: bufio.NewReaderSize(parentOut, retentionIndependentMaxFrame), done: make(chan struct{})}
	go func() { child.err = cmd.Wait(); close(child.done) }()
	context.AfterFunc(cctx, func() { commissionedCloseFiles(parentIn, parentOut) })
	p := &retentionIndependentClient{ctx: cctx, cancel: cancel, child: child, cfg: cfg, head: previous}
	var ready retentionAnchorConfig
	if e = child.send(cctx, cfg, retentionIndependentMaxFrame); e == nil {
		e = child.recv(cctx, &ready, retentionIndependentMaxFrame, 20*time.Second)
	}
	if e != nil || ready != cfg {
		p.abort()
		return nil, ErrBindingMismatch
	}
	return p, nil
}

func (p *retentionIndependentClient) call(ctx context.Context, op string, f SignedGenerationFloor, expected [32]byte, ch retentionClockChallenge) (retentionIndependentReply, error) {
	var zero retentionIndependentReply
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || p.ctx.Err() != nil || p.closed || !retentionSourceVerified(p.cfg, f) || expected != p.head.Anchor {
		return zero, ErrBindingMismatch
	}
	h := p.head
	empty := [32]byte{}
	switch op {
	case "provision":
		if h != zero || ch != (retentionClockChallenge{}) {
			return zero, ErrBindingMismatch
		}
	case "advance", "readback":
		b := h.Record.Body
		if h == zero || f.Generation < b.SourceRevision || (f.Generation == b.SourceRevision && f.Checkpoint != b.SourceCheckpoint) || (f.Generation > b.SourceRevision && f.Generation-b.SourceRevision != 1) {
			return zero, ErrBindingMismatch
		}
		if op == "advance" && ch != (retentionClockChallenge{}) {
			return zero, ErrBindingMismatch
		}
		if op == "readback" && (f.Generation != b.SourceRevision || ch.Scope != p.cfg.Scope || ch.PriorPin != expected || ch.SourceRevision != f.Generation || ch.SourceCheckpoint != f.Checkpoint || ch.Nonce == empty) {
			return zero, ErrBindingMismatch
		}
	default:
		return zero, ErrInvalidAuthority
	}
	bounded, cancel := context.WithTimeout(ctx, retentionClockBudget)
	defer cancel()
	q := retentionIndependentRequest{Op: op, Config: p.cfg, Source: f, Anchor: expected, Clock: h.Clock, Challenge: ch}
	p.child.seq++
	frame := retentionIndependentFrame{Seq: p.child.seq, Request: q}
	var response retentionIndependentResponse
	if e := p.child.send(bounded, frame, retentionIndependentMaxFrame); e != nil {
		p.cancel()
		return zero, e
	}
	if e := p.child.recv(bounded, &response, retentionIndependentMaxFrame, retentionClockBudget); e != nil {
		p.cancel()
		return zero, e
	}
	r := response.Reply
	s := r.ClockRecord.Body.Sample
	prior := h.ClockRecord.Body.Sample
	if response.Seq != frame.Seq || !validRetentionIndependentReply(p.cfg, r) || r.Record.Body.SourceRevision != f.Generation || r.Record.Body.SourceCheckpoint != f.Checkpoint ||
		s.Sequence != prior.Sequence+1 || s.Lower < prior.Lower || s.Upper < prior.Upper || r.Clock == h.Clock || bounded.Err() != nil ||
		(op == "readback" && (r.Anchor != expected || r.Readback.Clock.Challenge != ch)) ||
		(op != "readback" && (r.Record.Body.Clock != s || s.Challenge.PriorPin != expected || r.Anchor == expected)) {
		p.cancel()
		return zero, ErrFloorInvalid
	}
	if p.holder != nil {
		pin, e := p.holder.commit(bounded, p.holderPin, r)
		if e != nil {
			p.cancel()
			return zero, e
		}
		p.holderPin = pin
	}
	p.head = r
	return r, nil
}

func (p *retentionIndependentClient) close(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	p.child.in.Close()
	e := p.child.wait(ctx)
	p.cancel()
	commissionedCloseFiles(p.child.out)
	return e
}
func (p *retentionIndependentClient) abort() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.cancel()
	commissionedCloseFiles(p.child.in, p.child.out)
	<-p.child.done
}
