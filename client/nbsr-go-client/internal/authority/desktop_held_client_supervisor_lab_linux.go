//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"sync/atomic"
	"time"
)

// serveHeldSupervisorAdmission is a one-use private lane owned by the trusted
// same-host lab supervisor. It is never a GUI command or an authorization API.
func serveHeldSupervisorAdmission(ctx context.Context, in, out *os.File, owner, proof [32]byte, admit func(context.Context, heldAdmissionRequest) error) error {
	defer commissionedCloseFiles(in, out)
	if ctx == nil || ctx.Err() != nil || in == nil || out == nil || !distinctHeldClientPipes(in, out) || owner == ([32]byte{}) || proof == ([32]byte{}) || admit == nil {
		return ErrInvalidAuthority
	}
	stop := context.AfterFunc(ctx, func() { commissionedCloseFiles(in, out) })
	defer stop()
	readCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	deadline, _ := readCtx.Deadline()
	if in.SetReadDeadline(deadline) != nil {
		return ErrBindingMismatch
	}
	var q heldAdmissionRequest
	defer func() { clear(q.Wire) }()
	if e := readCommissionedGatewayValue(bufio.NewReaderSize(in, heldAdmissionMaxFrame), &q, heldAdmissionMaxFrame); e != nil {
		return ErrBindingMismatch
	}
	if readCtx.Err() != nil || q.Owner != owner || q.Proof != proof || len(q.Leaf) == 0 || len(q.Leaf) > 4096 || len(q.Wire) == 0 || len(q.Wire) > 4096 {
		return ErrBindingMismatch
	}
	grantDigest := sha256.Sum256(q.Wire)
	admissionCtx, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	if e := admit(admissionCtx, q); e != nil {
		return e
	}
	if admissionCtx.Err() != nil {
		return ErrBindingMismatch
	}
	deadline, _ = admissionCtx.Deadline()
	if out.SetWriteDeadline(deadline) != nil {
		return ErrBindingMismatch
	}
	return json.NewEncoder(out).Encode(heldAdmissionReply{Owner: owner, Digest: grantDigest, Accepted: true})
}

type heldSupervisorChild struct {
	opened                        atomic.Bool
	child                         *commissionedRoleChild
	admissionRead, admissionWrite *os.File
}

// startHeldSupervisorClient reuses the existing descriptor-pinned launcher.
// The returned private admission descriptors belong only to the supervisor.
func startHeldSupervisorClient(ctx context.Context, worker commissionedPinnedWorker, root string) (*heldSupervisorChild, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalidAuthority
	}
	childRead, parentWrite, e := os.Pipe()
	if e != nil {
		return nil, e
	}
	defer childRead.Close()
	parentRead, childWrite, e := os.Pipe()
	if e != nil {
		parentWrite.Close()
		return nil, e
	}
	defer childWrite.Close()
	child, e := startCommissionedRoleChild(ctx, worker, "client", root, "client-app", []*os.File{childRead, childWrite}, "")
	if e != nil {
		commissionedCloseFiles(parentRead, parentWrite)
		return nil, e
	}
	p := &heldSupervisorChild{child: child, admissionRead: parentRead, admissionWrite: parentWrite}
	context.AfterFunc(ctx, func() { commissionedCloseFiles(parentRead, parentWrite) })
	return p, nil
}

func heldSupervisorOpenReceipt(r heldClientReply, seq uint64) (heldClientReply, error) {
	if seq == 0 || seq > 256 || r.Seq != seq || r.State != "application_open" || r.Public != nil || r.Pending != nil || r.Device != nil || r.Marker != "" || r.Stream == nil ||
		r.Stream.Session == ([16]byte{}) || r.Stream.Channel == ([16]byte{}) || r.Stream.Stream >= 1<<62 {
		return heldClientReply{}, ErrBindingMismatch
	}
	return r, nil
}

// openApplication accepts only supervisor-provided routing and ownership.
// No grant or key crosses the returned public receipt.
func (p *heldSupervisorChild) openApplication(ctx context.Context, seq uint64, owner, proof [32]byte, cfg heldClientOpen, admit func(context.Context, heldAdmissionRequest) error) (heldClientReply, error) {
	if p == nil || p.child == nil || ctx == nil || ctx.Err() != nil || seq == 0 || seq > 256 || !p.opened.CompareAndSwap(false, true) {
		return heldClientReply{}, ErrInvalidAuthority
	}
	defer commissionedCloseFiles(p.admissionRead, p.admissionWrite)
	body, e := json.Marshal(cfg)
	if e != nil {
		return heldClientReply{}, e
	}
	if e = p.child.send(ctx, heldClientFrame{Seq: seq, Op: "app_open", Body: body}, heldClientMaxFrame); e != nil {
		return heldClientReply{}, e
	}
	if e = serveHeldSupervisorAdmission(ctx, p.admissionRead, p.admissionWrite, owner, proof, admit); e != nil {
		return heldClientReply{}, e
	}
	var r heldClientReply
	if e = p.child.recv(ctx, &r, heldClientMaxFrame, 12*time.Second); e != nil {
		return heldClientReply{}, e
	}
	return heldSupervisorOpenReceipt(r, seq)
}

type heldSupervisorPublicFrame struct {
	Seq uint64
	Op  string
}

// Public UI may request only predefined observations; no route, trace,
// admission material, operator instruction or arbitrary worker body.
func readHeldSupervisorPublicFrame(in *bufio.Reader, expected uint64) (heldSupervisorPublicFrame, error) {
	var q heldSupervisorPublicFrame
	if in == nil || expected == 0 || expected > 256 {
		return q, ErrInvalidAuthority
	}
	if e := readCommissionedGatewayValue(in, &q, 128); e != nil || q.Seq != expected {
		return heldSupervisorPublicFrame{}, ErrInvalidAuthority
	}
	switch q.Op {
	case "open", "read", "additional", "quit":
		return q, nil
	}
	return heldSupervisorPublicFrame{}, ErrInvalidAuthority
}

type heldSupervisorPublicState struct {
	original                                      wirepeer.HeldLabStreamIdentity
	opened, mid, finished, revoked, extra, closed bool
}

// This state controls only lab observations, never application authorization.
func (s *heldSupervisorPublicState) permit(op string) bool {
	if s == nil || s.closed {
		return false
	}
	switch op {
	case "open":
		return !s.opened
	case "read":
		return s.opened && !s.finished
	case "additional":
		return s.finished && !s.revoked && !s.extra
	case "quit":
		return true
	default:
		return false
	}
}
func (s *heldSupervisorPublicState) observe(op string, r heldClientReply, seq uint64) error {
	if !s.permit(op) || seq == 0 || seq > 256 || r.Seq != seq || r.Public != nil || r.Pending != nil || r.Device != nil {
		return ErrBindingMismatch
	}
	if op == "quit" {
		if r.State != "disconnected" || r.Stream != nil || r.Marker != "" {
			return ErrBindingMismatch
		}
		s.closed = true
		return nil
	}
	if r.Stream == nil || r.Stream.Session == ([16]byte{}) || r.Stream.Channel == ([16]byte{}) || r.Stream.Stream >= 1<<62 {
		return ErrBindingMismatch
	}
	switch op {
	case "open":
		if _, e := heldSupervisorOpenReceipt(r, seq); e != nil {
			return e
		}
		s.original = *r.Stream
		s.opened = true
	case "read":
		if *r.Stream != s.original {
			return ErrBindingMismatch
		}
		switch {
		case r.State == "application_data" && r.Marker == "M" && !s.mid:
			s.mid = true
		case r.State == "application_data" && r.Marker == "Q" && s.mid:
			s.finished = true
		case r.State == "application_revoked" && r.Marker == "remote_reset":
			s.revoked = true
			s.finished = true
		default:
			return ErrBindingMismatch
		}
	case "additional":
		if r.State != "application_additional" || r.Marker != "" || r.Stream.Session != s.original.Session || r.Stream.Channel != s.original.Channel || r.Stream.Stream == s.original.Stream {
			return ErrBindingMismatch
		}
		s.extra = true
	}
	return nil
}

// serveHeldSupervisorPublic relays only the action vocabulary to an already
// configured trusted controller. The callback is never supplied by the UI.
// Any ambiguous failure closes the public lane; no synthetic denial is sent.
func serveHeldSupervisorPublic(ctx context.Context, in, out *os.File, handle func(context.Context, string) (heldClientReply, uint64, error)) error {
	defer commissionedCloseFiles(in, out)
	if ctx == nil || ctx.Err() != nil || in == nil || out == nil || !distinctHeldClientPipes(in, out) || handle == nil {
		return ErrInvalidAuthority
	}
	stop := context.AfterFunc(ctx, func() { commissionedCloseFiles(in, out) })
	defer stop()
	reader := bufio.NewReaderSize(in, 128)
	var state heldSupervisorPublicState
	for seq := uint64(1); seq <= 256; seq++ {
		readCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		deadline, _ := readCtx.Deadline()
		if in.SetReadDeadline(deadline) != nil {
			cancel()
			return ErrBindingMismatch
		}
		q, e := readHeldSupervisorPublicFrame(reader, seq)
		cancel()
		if e != nil || ctx.Err() != nil || !state.permit(q.Op) {
			return ErrInvalidAuthority
		}
		r, workerSeq, e := handle(ctx, q.Op)
		if e != nil {
			return e
		}
		if ctx.Err() != nil || state.observe(q.Op, r, workerSeq) != nil {
			return ErrBindingMismatch
		}
		r.Seq = seq
		writeCtx, done := context.WithTimeout(ctx, 5*time.Second)
		deadline, _ = writeCtx.Deadline()
		if out.SetWriteDeadline(deadline) != nil {
			done()
			return ErrBindingMismatch
		}
		e = json.NewEncoder(out).Encode(r)
		done()
		if e != nil {
			return e
		}
		if q.Op == "quit" {
			return nil
		}
	}
	return ErrInvalidAuthority
}
