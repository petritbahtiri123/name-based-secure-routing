//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Gateway-only inherited control pipe. A failed or ambiguous exchange is
// terminal; the peer sees EOF and fences the source authority.
type commissionedGatewayIPC struct {
	in, out *os.File
	reader  *bufio.Reader
	mu      sync.Mutex
	once    sync.Once
	closed  atomic.Bool
	seq     uint64
}

func newCommissionedGatewayIPC(in, out *os.File) (*commissionedGatewayIPC, error) {
	if !commissionedPipe(in) || !commissionedPipe(out) || in == out {
		return nil, ErrInvalidAuthority
	}
	return &commissionedGatewayIPC{in: in, out: out, reader: bufio.NewReaderSize(in, commissionedGatewayMaxLine+1)}, nil
}

func (c *commissionedGatewayIPC) close() {
	c.once.Do(func() {
		c.closed.Store(true)
		_ = c.in.Close()
		_ = c.out.Close()
	})
}

func validCommissionedGatewayReply(op string, r commissionedGatewayReply) bool {
	empty := r.Floor == nil && r.Roster == nil && r.First == nil && r.Outcome == nil && r.Deadline == 0
	if r.Op == "rejected" {
		return empty
	}
	switch op {
	case "commission":
		return r.Op == "commissioned" && r.Floor != nil && r.Roster != nil && r.First == nil && r.Outcome == nil && r.Deadline == 0
	case "deadline":
		return r.Op == "deadline" && r.Floor == nil && r.Roster == nil && r.First == nil && r.Outcome == nil && r.Deadline != 0
	case "first":
		return r.Op == "first" && r.Floor != nil && r.Roster == nil && r.First != nil && r.Outcome == nil && r.Deadline == 0
	case "confirm":
		return r.Op == "confirmed" && r.Floor != nil && r.Roster == nil && r.First == nil && r.Outcome != nil && r.Deadline == 0
	case "terminal":
		return r.Op == "terminal" && empty
	case "exit":
		return r.Op == "bye" && empty
	}
	return false
}

func (c *commissionedGatewayIPC) call(ctx context.Context, q commissionedGatewayCommand) (commissionedGatewayReply, error) {
	var zero commissionedGatewayReply
	if ctx == nil || ctx.Err() != nil {
		return zero, ErrInvalidAuthority
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed.Load() || ctx.Err() != nil || c.seq >= commissionedAdminMaxCommands || q.Seq != 0 || q.ProfileName != "" || len(q.Wire) > maxACPAcquireRequestBodySize {
		return zero, ErrInvalidAuthority
	}
	switch q.Op {
	case "commission", "deadline", "first", "confirm", "terminal", "exit":
	default:
		return zero, ErrInvalidAuthority
	}
	q.Seq = c.seq + 1
	q.ProfileName = wirepeer.RoadmapAuthorityV3CommissionedProfileName
	raw, err := json.Marshal(q)
	if err != nil || len(raw) >= commissionedGatewayMaxLine {
		return zero, ErrInvalidAuthority
	}
	raw = append(raw, '\n')
	defer clear(raw)
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	ok := false
	defer func() {
		if !ok {
			c.close()
		}
	}()
	stop := context.AfterFunc(ctx, c.close)
	defer stop()
	if err = c.in.SetReadDeadline(deadline); err != nil {
		return zero, err
	}
	if err = c.out.SetWriteDeadline(deadline); err != nil {
		return zero, err
	}
	if n, err := c.out.Write(raw); err != nil || n != len(raw) {
		return zero, ErrInvalidAuthority
	}
	response, err := c.reader.ReadSlice('\n')
	if err != nil || len(response) < 2 || len(response) > commissionedGatewayMaxLine || ctx.Err() != nil {
		return zero, ErrInvalidAuthority
	}
	response = response[:len(response)-1]
	var r commissionedGatewayReply
	if json.Unmarshal(response, &r) != nil {
		return zero, ErrInvalidAuthority
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(response, canonical) || r.ProfileName != q.ProfileName || r.Seq != q.Seq || !validCommissionedGatewayReply(q.Op, r) || ctx.Err() != nil {
		return zero, ErrBindingMismatch
	}
	c.seq = q.Seq
	ok = true
	if r.Op == "rejected" {
		return zero, ErrBindingMismatch
	}
	if q.Op == "exit" {
		c.close()
	}
	return r, nil
}
