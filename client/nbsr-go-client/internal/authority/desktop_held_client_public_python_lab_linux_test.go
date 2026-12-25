//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type heldPublicTestRequest struct {
	op     string
	result chan heldPublicTestResult
}
type heldPublicTestResult struct {
	reply heldClientReply
	seq   uint64
	err   error
}
type heldPublicTestUI struct {
	process *heldSupervisorFrontendProcess
	in      *os.File
	out     *bufio.Reader
	outFile *os.File
	request chan heldPublicTestRequest
	ctx     context.Context
	seq     uint64
}

func startHeldPublicTestUI(t *testing.T, ctx context.Context, root string) *heldPublicTestUI {
	t.Helper()
	if root == "" || !filepath.IsAbs(root) || filepath.Dir(os.Getenv("NBSR_COMMISSIONED_CLIENT_BINARY_TEST")) != root {
		t.Fatal("exact installed package GUI directory required")
	}
	inRead, inWrite, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	outRead, outWrite, e := os.Pipe()
	if e != nil {
		commissionedCloseFiles(inRead, inWrite)
		t.Fatal(e)
	}
	frontend, err := hex.DecodeString(os.Getenv("NBSR_HELD_PUBLIC_FRONTEND_SHA256"))
	pairing, err2 := hex.DecodeString(os.Getenv("NBSR_HELD_PUBLIC_PAIRING_SHA256"))
	if err != nil || err2 != nil || len(frontend) != 32 || len(pairing) != 32 {
		commissionedCloseFiles(inRead, inWrite, outRead, outWrite)
		t.Fatal("independent frontend/pairing pins required")
	}
	p := &heldPublicTestUI{in: inWrite, out: bufio.NewReaderSize(outRead, heldClientMaxFrame), outFile: outRead, request: make(chan heldPublicTestRequest), ctx: ctx}
	proc, err := startHeldSupervisorFrontend(ctx, heldSupervisorFrontendPins{Root: root, Frontend: [32]byte(frontend), Pairing: [32]byte(pairing)}, "headless", "", inRead, outWrite, func(callCtx context.Context, op string) (heldClientReply, uint64, error) {
		rq := heldPublicTestRequest{op: op, result: make(chan heldPublicTestResult, 1)}
		select {
		case p.request <- rq:
		case <-callCtx.Done():
			return heldClientReply{}, 0, callCtx.Err()
		}
		select {
		case r := <-rq.result:
			return r.reply, r.seq, r.err
		case <-callCtx.Done():
			return heldClientReply{}, 0, callCtx.Err()
		}
	})
	commissionedCloseFiles(inRead, outWrite)
	if err != nil {
		commissionedCloseFiles(inWrite, outRead)
		t.Fatal("exact public frontend launcher", err)
	}
	p.process = proc
	t.Cleanup(func() { commissionedCloseFiles(inWrite, outRead); proc.close() })
	return p
}
func (p *heldPublicTestUI) invoke(t *testing.T, op string, actual func() (heldClientReply, uint64, error)) heldClientReply {
	t.Helper()
	p.seq++
	if e := p.in.SetWriteDeadline(time.Now().Add(5 * time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e := p.in.WriteString(op + "\n"); e != nil {
		t.Fatal(e)
	}
	var req heldPublicTestRequest
	select {
	case req = <-p.request:
	case <-p.process.done:
		t.Fatal("public supervisor ended before request", p.process.err)
	case <-p.ctx.Done():
		t.Fatal("public request timeout")
	}
	if req.op != op {
		req.result <- heldPublicTestResult{err: ErrBindingMismatch}
		t.Fatal("public action mismatch")
	}
	r, seq, e := actual()
	req.result <- heldPublicTestResult{r, seq, e}
	if e != nil {
		t.Fatal("real public action", e)
	}
	if e = p.outFile.SetReadDeadline(time.Now().Add(55 * time.Second)); e != nil {
		t.Fatal(e)
	}
	var got heldClientReply
	if e = readCommissionedGatewayValue(p.out, &got, heldClientMaxFrame); e != nil {
		t.Fatal("public Python response", e)
	}
	r.Seq = p.seq
	// The public lane changes only sequence numbers, never the receipt.
	expected, _ := json.Marshal(r)
	observed, _ := json.Marshal(got)
	if string(expected) != string(observed) {
		t.Fatal("public observation differs from real worker")
	}
	if op == "quit" {
		select {
		case <-p.process.done:
			if p.process.err != nil {
				t.Fatal("public supervisor cleanup", p.process.err)
			}
		case <-p.ctx.Done():
			t.Fatal("public cleanup timeout")
		}
		_ = p.in.Close()
	}
	return got
}
