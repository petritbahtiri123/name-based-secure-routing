//go:build (linux || windows) && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"time"
)

const heldAdmissionMaxFrame = 16384

// Only the trusted lab supervisor sees this transient proof-bound grant.
// The GUI/control protocol never carries it or any private key.
type heldAdmissionRequest struct {
	Owner, Proof [32]byte
	Leaf, Wire   []byte
}
type heldAdmissionReply struct {
	Owner, Digest [32]byte
	Accepted      bool
}
type heldClientAdmission struct {
	in, out *os.File
	reader  *bufio.Reader
	used    bool
}

func newHeldClientAdmission(controlIn, controlOut, in, out *os.File) (*heldClientAdmission, error) {
	files := []*os.File{controlIn, controlOut, in, out}
	for i, f := range files {
		if f == nil {
			return nil, ErrInvalidAuthority
		}
		for j := 0; j < i; j++ {
			if !distinctHeldClientPipes(f, files[j]) {
				return nil, ErrInvalidAuthority
			}
		}
	}
	return &heldClientAdmission{in: in, out: out, reader: bufio.NewReaderSize(in, heldAdmissionMaxFrame)}, nil
}

func (a *heldClientAdmission) first(ctx context.Context, q heldAdmissionRequest) error {
	if a == nil || a.used || ctx == nil || ctx.Err() != nil || q.Owner == ([32]byte{}) || q.Proof == ([32]byte{}) || len(q.Leaf) == 0 || len(q.Leaf) > 4096 || len(q.Wire) == 0 || len(q.Wire) > 4096 {
		return ErrInvalidAuthority
	}
	// Even an ambiguous result is terminal for this single-use admission path.
	a.used = true
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if a.in.SetReadDeadline(deadline) != nil || a.out.SetWriteDeadline(deadline) != nil {
		return ErrBindingMismatch
	}
	raw, e := json.Marshal(q)
	if e != nil || len(raw)+1 >= heldAdmissionMaxFrame {
		return ErrBindingMismatch
	}
	raw = append(raw, '\n')
	defer clear(raw)
	if n, e := a.out.Write(raw); e != nil || n != len(raw) {
		return ErrBindingMismatch
	}
	ack, e := a.reader.ReadSlice('\n')
	defer clear(ack)
	var v heldAdmissionReply
	if e != nil || len(ack) < 2 || len(ack) >= heldAdmissionMaxFrame || heldClientCanonical(ack[:len(ack)-1], &v) != nil || !v.Accepted || v.Owner != q.Owner || v.Digest != sha256.Sum256(q.Wire) || ctx.Err() != nil {
		return ErrBindingMismatch
	}
	return nil
}
func (a *heldClientAdmission) close() {
	if a != nil {
		_ = a.in.Close()
		_ = a.out.Close()
	}
}
