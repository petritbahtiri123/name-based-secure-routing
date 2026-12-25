//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"testing"
	"time"
)

type heldClientTestProcess struct {
	child      *commissionedRoleChild
	ctx        context.Context
	seq        uint64
	public     heldClientPublic
	supervisor *heldSupervisorChild
}

func startHeldClientTestProcess(t *testing.T, ctx context.Context, root string, scope heldClientProvision, application ...bool) *heldClientTestProcess {
	t.Helper()
	d, e := hex.DecodeString(os.Getenv("NBSR_COMMISSIONED_CLIENT_BINARY_SHA256"))
	if e != nil || len(d) != 32 {
		t.Fatal("client pin")
	}
	worker := commissionedPinnedWorker{Path: os.Getenv("NBSR_COMMISSIONED_CLIENT_BINARY_TEST"), SHA256: [32]byte(d)}
	var c *commissionedRoleChild
	var supervisor *heldSupervisorChild
	if len(application) == 1 && application[0] {
		p, err := startHeldSupervisorClient(ctx, worker, root)
		if err != nil {
			t.Fatal("start exact supervised client", err)
		}
		c, supervisor = p.child, p
		t.Cleanup(func() { commissionedCloseFiles(p.admissionRead, p.admissionWrite) })
	} else {
		c, e = startCommissionedRoleChild(ctx, worker, "client", root, "client", nil, "")
		if e != nil {
			t.Fatal("start exact client", e)
		}
	}
	p := &heldClientTestProcess{child: c, ctx: ctx, supervisor: supervisor}
	t.Cleanup(func() { commissionedCloseFiles(c.in, c.out); _ = c.cmd.Process.Kill(); <-c.done })
	r := p.call(t, "provision", scope, "not_enrolled")
	if r.Public == nil || r.Public.Key.Thumbprint != sha256.Sum256(r.Public.Public[:]) || r.Public.Proof == ([32]byte{}) {
		t.Fatal("client identity public binding")
	}
	p.public = *r.Public
	return p
}
func (p *heldClientTestProcess) call(t *testing.T, op string, body any, want string) heldClientReply {
	t.Helper()
	raw, e := json.Marshal(body)
	if e != nil {
		t.Fatal(e)
	}
	p.seq++
	if e = p.child.send(p.ctx, heldClientFrame{Seq: p.seq, Op: op, Body: raw}, heldClientMaxFrame); e != nil {
		t.Fatal("client private send", op, e)
	}
	var r heldClientReply
	if e = p.child.recv(p.ctx, &r, heldClientMaxFrame, 45*time.Second); e != nil || r.Seq != p.seq || r.State != want {
		t.Fatal("client reply", op, r.State, e)
	}
	return r
}
func (p *heldClientTestProcess) openApplication(t *testing.T, pair commissionedPairController, owner [32]byte, c wirepeer.HeldLabApplicationConfig, id string) (wirepeer.HeldLabStreamIdentity, error) {
	var zero wirepeer.HeldLabStreamIdentity
	if p.supervisor == nil {
		return zero, ErrInvalidAuthority
	}
	p.seq++
	reply, e := p.supervisor.openApplication(p.ctx, p.seq, owner, p.public.Proof, heldClientOpen{Gateway: c, Trace: id}, func(ctx context.Context, q heldAdmissionRequest) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Only the adversarial test driver injects the wrong proof.
		bad := q.Proof
		bad[0] ^= 1
		if _, err := pair.Gateway(commissionedGatewaySupervisorCommand{Op: "first", Owner: q.Owner, Proof: bad, Leaf: q.Leaf, Wire: q.Wire}, "first"); err == nil {
			return ErrBindingMismatch
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := pair.Gateway(commissionedGatewaySupervisorCommand{Op: "first", Owner: q.Owner, Proof: q.Proof, Leaf: q.Leaf, Wire: q.Wire}, "first")
		return err
	})
	if e != nil {
		return zero, e
	}
	return *reply.Stream, nil
}

func (p *heldClientTestProcess) close(t *testing.T) {
	t.Helper()
	p.call(t, "quit", struct{}{}, "disconnected")
	p.child.in.Close()
	if e := p.child.wait(p.ctx); e != nil {
		t.Fatal("client cleanup", e)
	}
}
func TestHeldClientRealEnrollmentProcess(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_CLIENT_BINARY_TEST") == "" {
		t.Skip("requires exact separately pinned client binary")
	}
	runCommissionedLiveSourceProcess(t, true, true)
}
