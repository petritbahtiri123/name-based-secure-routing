//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Source-facing frames contain no clock head, private key, storage path or
// caller-selected independent role config. The trusted supervisor owns these.
type commissionedRetentionSourceRequest struct {
	Seq       uint64
	Op        string
	Floor     SignedGenerationFloor
	Anchor    [32]byte
	Challenge retentionClockChallenge
}
type commissionedRetentionSourceResponse struct {
	Seq      uint64
	Anchor   [32]byte
	Record   retentionAnchorRecord
	Readback retentionFreshReadback
}

func serveCommissionedRetentionSource(ctx context.Context, controller *retentionIndependentClient, in, out *os.File) error {
	if ctx == nil || ctx.Err() != nil || controller == nil || !commissionedPipe(in) || !commissionedPipe(out) {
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
	stop := context.AfterFunc(ctx, func() { commissionedCloseFiles(in, out) })
	defer stop()
	defer commissionedCloseFiles(in, out)
	reader := bufio.NewReaderSize(in, retentionIndependentMaxFrame)
	for seq := uint64(1); seq <= commissionedAdminMaxCommands; seq++ {
		if _, e = reader.Peek(1); e == io.EOF {
			return nil
		} else if e != nil {
			return e
		}
		var q commissionedRetentionSourceRequest
		if e = readCommissionedGatewayValue(reader, &q, retentionIndependentMaxFrame); e != nil || q.Seq != seq {
			return ErrInvalidAuthority
		}
		switch q.Op {
		case "provision", "advance", "readback":
		default:
			return ErrInvalidAuthority
		}
		r, e := controller.call(ctx, q.Op, q.Floor, q.Anchor, q.Challenge)
		if e != nil {
			return e
		}
		if e = writeRetentionIndependentFrame(out, commissionedRetentionSourceResponse{Seq: seq, Anchor: r.Anchor, Record: r.Record, Readback: r.Readback}); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}

type commissionedRetentionSourcePipe struct {
	mu      sync.Mutex
	cfg     retentionAnchorConfig
	in, out *os.File
	reader  *bufio.Reader
	seq     uint64
	head    retentionAnchorHead
	blocked bool
}

func newCommissionedRetentionSourcePipe(cfg retentionAnchorConfig, in, out *os.File) (*commissionedRetentionSourcePipe, error) {
	if !validRetentionConfig(cfg) || !commissionedPipe(in) || !commissionedPipe(out) {
		return nil, ErrBindingMismatch
	}
	a, e := in.Stat()
	if e != nil {
		return nil, e
	}
	b, e := out.Stat()
	if e != nil || os.SameFile(a, b) {
		return nil, ErrBindingMismatch
	}
	return &commissionedRetentionSourcePipe{cfg: cfg, in: in, out: out, reader: bufio.NewReaderSize(in, retentionIndependentMaxFrame)}, nil
}
func (p *commissionedRetentionSourcePipe) configuration() retentionAnchorConfig { return p.cfg }
func (p *commissionedRetentionSourcePipe) requestLocked(ctx context.Context, op string, f SignedGenerationFloor, pin [32]byte, ch retentionClockChallenge) (commissionedRetentionSourceResponse, error) {
	var zero commissionedRetentionSourceResponse
	if ctx == nil || ctx.Err() != nil || p.blocked || !retentionSourceVerified(p.cfg, f) || pin != p.head.Pin || p.seq >= commissionedAdminMaxCommands {
		return zero, ErrBindingMismatch
	}
	if op != "provision" && pin == ([32]byte{}) {
		return zero, ErrBindingMismatch
	}
	if op == "provision" && pin != ([32]byte{}) {
		return zero, ErrBindingMismatch
	}
	deadline := time.Now().Add(retentionClockBudget)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	p.seq++
	q := commissionedRetentionSourceRequest{Seq: p.seq, Op: op, Floor: f, Anchor: pin, Challenge: ch}
	fail := func(e error) (commissionedRetentionSourceResponse, error) {
		p.blocked = true
		commissionedCloseFiles(p.in, p.out)
		return zero, e
	}
	raw, e := json.Marshal(q)
	if e != nil || len(raw) >= retentionIndependentMaxFrame {
		return fail(ErrInvalidAuthority)
	}
	raw = append(raw, '\n')
	defer clear(raw)
	if e = p.out.SetWriteDeadline(deadline); e != nil {
		return fail(e)
	}
	if n, e := p.out.Write(raw); e != nil || n != len(raw) {
		return fail(ErrFloorInvalid)
	}
	if e = p.in.SetReadDeadline(deadline); e != nil {
		return fail(e)
	}
	var r commissionedRetentionSourceResponse
	if e = readCommissionedGatewayValue(p.reader, &r, retentionIndependentMaxFrame); e != nil || r.Seq != p.seq || bounded.Err() != nil {
		return fail(ErrFloorInvalid)
	}
	record, e := json.Marshal(r.Record)
	b := r.Record.Body
	if e != nil || r.Anchor == ([32]byte{}) || sha256.Sum256(record) != r.Anchor || !retentionRecordValid(p.cfg, r.Record) || b.SourceRevision != f.Generation || b.SourceCheckpoint != f.Checkpoint {
		return fail(ErrFloorInvalid)
	}
	if op == "readback" {
		if r.Anchor != pin || r.Readback.Record != r.Record {
			return fail(ErrBindingMismatch)
		}
		if _, e = verifyRetentionFreshReadback(p.cfg, f, pin, ch, r.Readback); e != nil {
			return fail(e)
		}
	} else {
		if r.Anchor == pin || r.Readback != (retentionFreshReadback{}) || b.Clock.Challenge.PriorPin != pin {
			return fail(ErrBindingMismatch)
		}
	}
	p.head = retentionAnchorHead{Record: r.Record, Body: b, Pin: r.Anchor}
	return r, nil
}
func (p *commissionedRetentionSourcePipe) provision(ctx context.Context, f SignedGenerationFloor) (retentionAnchorHead, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, e := p.requestLocked(ctx, "provision", f, [32]byte{}, retentionClockChallenge{})
	if e != nil {
		return retentionAnchorHead{}, e
	}
	return p.head, nil
}
func (p *commissionedRetentionSourcePipe) advance(ctx context.Context, pin [32]byte, f SignedGenerationFloor) (retentionAnchorHead, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, e := p.requestLocked(ctx, "advance", f, pin, retentionClockChallenge{})
	if e != nil {
		return retentionAnchorHead{}, e
	}
	return p.head, nil
}
func (p *commissionedRetentionSourcePipe) current(ctx context.Context, f SignedGenerationFloor, pin [32]byte) (retentionAnchorHead, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ch := retentionClockChallenge{Scope: p.cfg.Scope, PriorPin: pin, SourceRevision: f.Generation, SourceCheckpoint: f.Checkpoint}
	if _, e := rand.Read(ch.Nonce[:]); e != nil {
		return retentionAnchorHead{}, e
	}
	_, e := p.requestLocked(ctx, "readback", f, pin, ch)
	if e != nil {
		return retentionAnchorHead{}, e
	}
	return p.head, nil
}
func (p *commissionedRetentionSourcePipe) readback(ctx context.Context, ch retentionClockChallenge) (retentionFreshReadback, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.head.Body
	if p.head.Pin != ch.PriorPin || b.SourceRevision != ch.SourceRevision || b.SourceCheckpoint != ch.SourceCheckpoint {
		return retentionFreshReadback{}, ErrBindingMismatch
	}
	f := SignedGenerationFloor{SourceOperator: p.cfg.SourceOperator, Profile: p.cfg.Profile, Generation: b.SourceRevision, Checkpoint: b.SourceCheckpoint, SignedEvidence: b.SourceSignature[:]}
	r, e := p.requestLocked(ctx, "readback", f, ch.PriorPin, ch)
	return r.Readback, e
}
