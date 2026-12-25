//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedPairController interface {
	StartSource(commissionedSourceBootstrap) (commissionedSourceReady, error)
	LaunchGateway(context.Context, wirepeer.RoadmapAuthorityV3Profile, wirepeer.RoadmapCommissionedRouteScope, netip.AddrPort, []string) (netip.AddrPort, []byte, error)
	Admin(commissionedAdminCommand) (commissionedAdminReply, error)
	Gateway(commissionedGatewaySupervisorCommand, string) (commissionedGatewaySupervisorReply, error)
	Close() error
	Abort()
}

type commissionedExternalPair struct {
	ctx    context.Context
	cancel context.CancelFunc
	child  *commissionedRoleChild
}

func startCommissionedExternalPair(ctx context.Context, path, digest string, cfg commissionedPairProvision) (*commissionedExternalPair, commissionedPairPins, error) {
	var pins commissionedPairPins
	hash, e := hex.DecodeString(digest)
	if e != nil || len(hash) != 32 {
		return nil, pins, ErrBindingMismatch
	}
	f, e := openCommissionedPinnedWorker(commissionedPinnedWorker{Path: path, SHA256: [32]byte(hash)}, "pair")
	if e != nil {
		return nil, pins, e
	}
	defer f.Close()
	in, write, e := os.Pipe()
	if e != nil {
		return nil, pins, e
	}
	read, out, e := os.Pipe()
	if e != nil {
		commissionedCloseFiles(in, write)
		return nil, pins, e
	}
	defer commissionedCloseFiles(in, out)
	cctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(cctx, "/proc/self/fd/3", "serve", wirepeer.RoadmapAuthorityV3CommissionedProfileName)
	cmd.Env = []string{}
	cmd.Stdin = in
	cmd.Stdout = out
	cmd.ExtraFiles = []*os.File{f}
	if e = cmd.Start(); e != nil {
		cancel()
		commissionedCloseFiles(read, write)
		return nil, pins, e
	}
	c := &commissionedRoleChild{cmd: cmd, in: write, out: read, reader: bufio.NewReaderSize(read, commissionedSourceBootstrapMax), done: make(chan struct{})}
	go func() { c.err = cmd.Wait(); close(c.done) }()
	p := &commissionedExternalPair{ctx: cctx, cancel: cancel, child: c}
	if e = p.call("provision", cfg, &pins, 45*time.Second); e != nil {
		p.Abort()
		return nil, pins, e
	}
	return p, pins, nil
}
func (p *commissionedExternalPair) call(op string, in, out any, wait time.Duration) error {
	c := p.child
	body, e := json.Marshal(in)
	if e != nil {
		return e
	}
	defer clear(body)
	c.seq++
	q := commissionedPairFrame{Profile: wirepeer.RoadmapAuthorityV3CommissionedProfileName, Seq: c.seq, Op: op, Body: body}
	if e = c.send(p.ctx, q, commissionedSourceBootstrapMax); e != nil {
		return e
	}
	var r commissionedPairFrame
	if e = c.recv(p.ctx, &r, commissionedSourceBootstrapMax, wait); e != nil {
		return e
	}
	defer clear(r.Body)
	if r.Profile != q.Profile || r.Seq != q.Seq || r.Op != op {
		return ErrBindingMismatch
	}
	return decodeCommissionedPairBody(r.Body, out)
}
func (p *commissionedExternalPair) StartSource(c commissionedSourceBootstrap) (r commissionedSourceReady, e error) {
	e = p.call("source", c, &r, 25*time.Second)
	return
}
func (p *commissionedExternalPair) LaunchGateway(ctx context.Context, v wirepeer.RoadmapAuthorityV3Profile, r wirepeer.RoadmapCommissionedRouteScope, o netip.AddrPort, ids []string) (netip.AddrPort, []byte, error) {
	var reply commissionedPairGatewayReady
	if ctx.Err() != nil {
		return reply.Endpoint, nil, ctx.Err()
	}
	e := p.call("gateway", commissionedPairGatewayStart{Profile: v, Route: r, Origin: o, TraceIDs: ids}, &reply, 25*time.Second)
	return reply.Endpoint, reply.TLS, e
}
func (p *commissionedExternalPair) Admin(c commissionedAdminCommand) (r commissionedAdminReply, e error) {
	e = p.call("admin", c, &r, 8*time.Second)
	return
}
func (p *commissionedExternalPair) Gateway(c commissionedGatewaySupervisorCommand, want string) (r commissionedGatewaySupervisorReply, e error) {
	e = p.call("control", c, &r, 8*time.Second)
	if e == nil && r.Op != want {
		e = ErrBindingMismatch
	}
	return
}
func (p *commissionedExternalPair) Close() error {
	if e := p.call("close", struct{}{}, &struct{}{}, 12*time.Second); e != nil {
		return e
	}
	p.child.in.Close()
	return p.child.wait(p.ctx)
}
func (p *commissionedExternalPair) Abort() {
	p.cancel()
	commissionedCloseFiles(p.child.in, p.child.out)
	<-p.child.done
}

// Retain kernel pidfds for exact direct children before injecting a fault.
// No kill by name, process enumeration outside this supervisor, or PID reuse.
type commissionedFaultChild struct {
	fd   int
	role string
}

func (p *commissionedExternalPair) faultChildren(wantGateway bool) ([]commissionedFaultChild, error) {
	parent := p.child.cmd.Process.Pid
	ids := map[int]bool{}
	tasks, e := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", parent))
	if e != nil {
		return nil, e
	}
	for _, f := range tasks {
		b, e := os.ReadFile(f)
		if e != nil {
			if os.IsNotExist(e) {
				continue
			}
			return nil, e
		}
		for _, v := range strings.Fields(string(b)) {
			id, e := strconv.Atoi(v)
			if e != nil {
				return nil, e
			}
			ids[id] = true
		}
	}
	var out []commissionedFaultChild
	ok := false
	defer func() {
		if !ok {
			for _, c := range out {
				unix.Close(c.fd)
			}
		}
	}()
	seen := map[string]bool{}
	for id := range ids {
		fd, e := unix.PidfdOpen(id, 0)
		if e != nil {
			return nil, e
		}
		keep := false
		func() {
			defer func() {
				if !keep {
					unix.Close(fd)
				}
			}()
			stat, e := os.ReadFile(fmt.Sprintf("/proc/%d/stat", id))
			if e != nil {
				return
			}
			fields := strings.Fields(string(stat[strings.LastIndex(string(stat), ")")+1:]))
			if len(fields) < 20 || fields[1] != strconv.Itoa(parent) {
				return
			}
			f, e := os.Open(fmt.Sprintf("/proc/%d/exe", id))
			if e != nil {
				return
			}
			h := sha256.New()
			n, e := io.Copy(h, io.LimitReader(f, commissionedRoleMaxBinary+1))
			f.Close()
			if e != nil || n > commissionedRoleMaxBinary {
				return
			}
			digest := hex.EncodeToString(h.Sum(nil))
			role := ""
			for _, s := range []string{"source", "gateway", "independent"} {
				env := "NBSR_COMMISSIONED_" + strings.ToUpper(s) + "_BINARY_SHA256"
				if s == "independent" {
					env = "NBSR_RETENTION_INDEPENDENT_BINARY_SHA256"
				}
				if digest == os.Getenv(env) {
					role = s
				}
			}
			if role == "" || seen[role] {
				return
			}
			// The pidfd must still refer to a live process after verifying identity.
			poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if n, e := unix.Poll(poll, 0); e != nil || n != 0 {
				return
			}
			seen[role] = true
			keep = true
			out = append(out, commissionedFaultChild{fd: fd, role: role})
		}()
	}
	if !seen["source"] || (wantGateway && !seen["gateway"]) || (!wantGateway && seen["gateway"]) {
		return nil, ErrBindingMismatch
	}
	ok = true
	return out, nil
}
func (p *commissionedExternalPair) observeFault(children []commissionedFaultChild) error {
	defer func() {
		for _, c := range children {
			unix.Close(c.fd)
		}
	}()
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case <-p.child.done:
		if p.child.err == nil {
			return ErrBindingMismatch
		}
	case <-timer.C:
		return context.DeadlineExceeded
	}
	for _, c := range children {
		poll := []unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}
		n, e := unix.Poll(poll, 0)
		if e != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
			return ErrBindingMismatch
		}
	}
	return nil
}
