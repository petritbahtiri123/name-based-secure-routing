//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

const commissionedRoleMaxBinary = 64 << 20

type commissionedPinnedWorker struct {
	Path   string
	SHA256 [32]byte
}

// Same-user private lab only. Open the anchored regular file, hash the exact
// executable descriptor and exec that descriptor (not a second path lookup).
func openCommissionedPinnedWorker(w commissionedPinnedWorker, role string) (*os.File, error) {
	if (role != "source" && role != "gateway" && role != "pair" && role != "independent" && role != "client") || w.SHA256 == ([32]byte{}) || !filepath.IsAbs(w.Path) || filepath.Clean(w.Path) != w.Path || filepath.Base(w.Path) != "nbsr-commissioned-"+role+"-lab" {
		return nil, ErrBindingMismatch
	}
	dir, e := openLinuxEnrollmentDir(filepath.Dir(w.Path))
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	fd, e := unix.Openat(int(dir.Fd()), filepath.Base(w.Path), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, ErrStoragePathRejected
	}
	f := os.NewFile(uintptr(fd), w.Path)
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 20 || st.Size > commissionedRoleMaxBinary {
		return nil, ErrStoragePathRejected
	}
	var header [20]byte
	if _, e = io.ReadFull(f, header[:]); e != nil || !bytes.Equal(header[:6], []byte{0x7f, 'E', 'L', 'F', 2, 1}) || header[18] != 0x3e || header[19] != 0 {
		return nil, ErrBindingMismatch
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, e
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, commissionedRoleMaxBinary+1))
	if e != nil || n != st.Size || !bytes.Equal(h.Sum(nil), w.SHA256[:]) {
		return nil, ErrBindingMismatch
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return nil, e
	}
	keep = true
	return f, nil
}

type commissionedRoleChild struct {
	cmd     *exec.Cmd
	in, out *os.File
	reader  *bufio.Reader
	done    chan struct{}
	err     error
	seq     uint64
}

func commissionedCloseFiles(files ...*os.File) {
	for _, f := range files {
		if f != nil {
			_ = f.Close()
		}
	}
}
func startCommissionedRoleChild(ctx context.Context, w commissionedPinnedWorker, role, root, operation string, extra []*os.File, sourceRole string) (*commissionedRoleChild, error) {
	if role == "independent" || (role == "client") != (operation == "client" || operation == "client-app") || ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalidAuthority
	}
	expected := ""
	switch operation {
	case "client":
		if role != "client" || len(extra) != 0 || sourceRole != "" {
			return nil, ErrInvalidAuthority
		}
	case "client-app":
		if role != "client" || len(extra) != 2 || sourceRole != "" || !distinctHeldClientPipes(extra[0], extra[1]) {
			return nil, ErrInvalidAuthority
		}
	case "provision":
		if len(extra) != 0 {
			return nil, ErrInvalidAuthority
		}
	case "provision-independent":
		if role != "source" || len(extra) != 0 || sourceRole != "" {
			return nil, ErrInvalidAuthority
		}
	case "serve":
		if len(extra) != 2 {
			return nil, ErrInvalidAuthority
		}
		expected = "keys"
	case "serve-live":
		if role != "source" || len(extra) != 2 || sourceRole != "" {
			return nil, ErrInvalidAuthority
		}
		expected = "keys"
	case "recover-independent":
		if role != "source" || len(extra) != 2 || sourceRole != "" {
			return nil, ErrInvalidAuthority
		}
	case "serve-live-independent":
		if role != "source" || len(extra) != 4 || sourceRole != "" {
			return nil, ErrInvalidAuthority
		}
		expected = "keys"
	default:
		return nil, ErrInvalidAuthority
	}
	if operation == "recover-independent" {
		if commissionedPrivateDirectory(root) != nil {
			return nil, ErrStoragePathRejected
		}
	} else if !commissionedFreshRoot(root, expected) {
		return nil, ErrStoragePathRejected
	}
	if operation == "serve" && role == "source" && sourceRole != "admin" && sourceRole != "auditor" {
		return nil, ErrInvalidAuthority
	}
	binary, e := openCommissionedPinnedWorker(w, role)
	if e != nil {
		return nil, e
	}
	defer binary.Close()
	childIn, parentIn, e := os.Pipe()
	if e != nil {
		return nil, e
	}
	parentOut, childOut, e := os.Pipe()
	if e != nil {
		commissionedCloseFiles(childIn, parentIn)
		return nil, e
	}
	ok := false
	defer func() {
		commissionedCloseFiles(childIn, childOut)
		if !ok {
			commissionedCloseFiles(parentIn, parentOut)
		}
	}()
	profile := wirepeer.RoadmapAuthorityV3CommissionedProfileName
	if role == "client" {
		profile = HeldClientLabProfile
	}
	args := []string{operation, profile}
	if role == "source" && operation == "serve" {
		args = append(args, sourceRole)
	}
	cmd := exec.CommandContext(ctx, fmt.Sprintf("/proc/self/fd/%d", 3+len(extra)), args...)
	cmd.Dir = root
	cmd.Env = []string{}
	if operation == "recover-independent" {
		cmd.Stderr = os.Stderr
	}
	cmd.Stdin = childIn
	cmd.Stdout = childOut
	cmd.ExtraFiles = append(append([]*os.File{}, extra...), binary)
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	child := &commissionedRoleChild{cmd: cmd, in: parentIn, out: parentOut, reader: bufio.NewReaderSize(parentOut, commissionedSourceBootstrapMax), done: make(chan struct{})}
	go func() { child.err = cmd.Wait(); close(child.done) }()
	context.AfterFunc(ctx, func() { commissionedCloseFiles(parentIn, parentOut) })
	ok = true
	return child, nil
}
func (c *commissionedRoleChild) send(ctx context.Context, v any, max int) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	data, e := json.Marshal(v)
	if e != nil || len(data) >= max {
		return ErrInvalidAuthority
	}
	data = append(data, '\n')
	defer clear(data)
	deadline := time.Now().Add(5 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if e = c.in.SetWriteDeadline(deadline); e != nil {
		return e
	}
	n, e := c.in.Write(data)
	if e != nil {
		return e
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}
func (c *commissionedRoleChild) recv(ctx context.Context, v any, max int, limit time.Duration) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	deadline := time.Now().Add(limit)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if e := c.out.SetReadDeadline(deadline); e != nil {
		return e
	}
	return readCommissionedGatewayValue(c.reader, v, max)
}
func (c *commissionedRoleChild) wait(ctx context.Context) error {
	select {
	case <-c.done:
		return c.err
	case <-ctx.Done():
		return ctx.Err()
	}
}
func provisionCommissionedPinnedRole(ctx context.Context, w commissionedPinnedWorker, role, root string, pins any) error {
	return provisionCommissionedPinnedRoleOperation(ctx, w, role, root, "provision", pins)
}
func provisionCommissionedPinnedRoleOperation(ctx context.Context, w commissionedPinnedWorker, role, root, operation string, pins any) error {
	if operation != "provision" && operation != "provision-independent" {
		return ErrInvalidAuthority
	}
	child, e := startCommissionedRoleChild(ctx, w, role, root, operation, nil, "")
	if e != nil {
		return e
	}
	defer commissionedCloseFiles(child.in, child.out)
	child.in.Close()
	if e = child.recv(ctx, pins, commissionedGatewayMaxLine, 20*time.Second); e != nil {
		_ = child.cmd.Process.Kill()
		<-child.done
		return e
	}
	if e = child.wait(ctx); e != nil {
		_ = child.cmd.Process.Kill()
		<-child.done
		return e
	}
	if _, e = child.reader.ReadByte(); e != io.EOF {
		return ErrBindingMismatch
	}
	return nil
}

// Non-network, same-user lab supervisor. The two roles hold their own keys.
// The supervisor only handles public bootstrap and typed Control FIFO records.
type commissionedPairLauncher struct {
	ctx                                    context.Context
	cancel                                 context.CancelFunc
	mu                                     sync.Mutex
	closing                                atomic.Bool
	sourceWorker, gatewayWorker            commissionedPinnedWorker
	sourceRoot, gatewayRoot, role          string
	sourcePins                             commissionedSourcePins
	gatewayPins                            commissionedGatewayPins
	source, gateway                        *commissionedRoleChild
	gatewayRead, gatewayWrite              *os.File
	provisioned, sourceReady, gatewayReady bool
	liveMode                               bool
	independent                            *commissionedPairIndependent
	retention                              *retentionIndependentClient
	retentionDone                          chan error
	liveCfg                                commissionedLiveSourceBootstrap
	liveScope                              [32]byte
}

func newCommissionedPairLauncher(ctx context.Context, source, gateway commissionedPinnedWorker, sourceRoot, gatewayRoot, role string) (*commissionedPairLauncher, error) {
	if ctx == nil || ctx.Err() != nil || (role != "admin" && role != "auditor") || !desktopPolicyRootSeparated(sourceRoot, gatewayRoot) || !commissionedFreshRoot(sourceRoot, "") || !commissionedFreshRoot(gatewayRoot, "") || source.SHA256 == gateway.SHA256 {
		return nil, ErrInvalidAuthority
	}
	for _, v := range []struct {
		w    commissionedPinnedWorker
		role string
	}{{source, "source"}, {gateway, "gateway"}} {
		f, e := openCommissionedPinnedWorker(v.w, v.role)
		if e != nil {
			return nil, e
		}
		f.Close()
	}
	c, cancel := context.WithTimeout(ctx, commissionedSourceLabDuration)
	return &commissionedPairLauncher{ctx: c, cancel: cancel, sourceWorker: source, gatewayWorker: gateway, sourceRoot: sourceRoot, gatewayRoot: gatewayRoot, role: role}, nil
}
func (p *commissionedPairLauncher) configureIndependent(c commissionedPairIndependent) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || p.provisioned || p.independent != nil || !desktopPolicyRootSeparated(c.Root, p.sourceRoot) || !desktopPolicyRootSeparated(c.Root, p.gatewayRoot) || !commissionedFreshRoot(c.Root, "") || c.Worker.SHA256 == p.sourceWorker.SHA256 || c.Worker.SHA256 == p.gatewayWorker.SHA256 {
		return ErrBindingMismatch
	}
	if c.HolderRoot != "" && (!commissionedFreshRoot(c.HolderRoot, "") || !desktopPolicyRootSeparated(c.HolderRoot, c.Root) || !desktopPolicyRootSeparated(c.HolderRoot, p.sourceRoot) || !desktopPolicyRootSeparated(c.HolderRoot, p.gatewayRoot)) {
		return ErrStoragePathRejected
	}
	f, e := openCommissionedPinnedWorker(c.Worker, "independent")
	if e != nil {
		return e
	}
	f.Close()
	p.independent = &c
	return nil
}
func (p *commissionedPairLauncher) Provision() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil || p.provisioned {
		return ErrInvalidAuthority
	}
	op := "provision"
	var external retentionIndependentPins
	if p.independent != nil {
		var e error
		external, e = provisionIndependentPinnedRole(p.ctx, p.independent.Worker, p.independent.Root)
		if e != nil {
			p.cancel()
			return e
		}
		op = "provision-independent"
	}
	if e := provisionCommissionedPinnedRoleOperation(p.ctx, p.sourceWorker, "source", p.sourceRoot, op, &p.sourcePins); e != nil {
		p.cancel()
		return e
	}
	if p.independent != nil {
		if p.sourcePins[2] != ([32]byte{}) || p.sourcePins[3] != ([32]byte{}) {
			p.cancel()
			return ErrBindingMismatch
		}
		p.sourcePins[2], p.sourcePins[3] = external.Anchor, external.Clock
	}
	if e := provisionCommissionedPinnedRole(p.ctx, p.gatewayWorker, "gateway", p.gatewayRoot, &p.gatewayPins); e != nil {
		p.cancel()
		return e
	}
	seen := map[[32]byte]bool{}
	all := append(append([][32]byte{}, p.sourcePins[:]...), p.gatewayPins.Receipt, p.gatewayPins.TLS)
	for _, pin := range all {
		if pin == ([32]byte{}) || seen[pin] {
			p.cancel()
			return ErrBindingMismatch
		}
		seen[pin] = true
	}
	p.provisioned = true
	return nil
}
func (p *commissionedPairLauncher) watch(c *commissionedRoleChild) {
	go func() {
		<-c.done
		if !p.closing.Load() {
			p.cancel()
		}
	}()
}
func (p *commissionedPairLauncher) sourceConfigMatches(cfg commissionedSourceBootstrap) bool {
	return p.provisioned && p.source == nil && p.ctx.Err() == nil && cfg.Gateway == p.gatewayPins.Receipt && cfg.SourcePins == p.sourcePins && cfg.GatewayDir == filepath.Join(p.gatewayRoot, "authority-v3")
}
func (p *commissionedPairLauncher) startSourceChildLocked(operation, role string, body any) (result error) {
	si, gw, e := os.Pipe()
	if e != nil {
		return e
	}
	gr, so, e := os.Pipe()
	if e != nil {
		commissionedCloseFiles(si, gw)
		return e
	}
	defer commissionedCloseFiles(si, so)
	defer func() {
		if result != nil {
			commissionedCloseFiles(gr, gw)
			p.cancel()
		}
	}()
	p.gatewayRead, p.gatewayWrite = gr, gw
	extra := []*os.File{si, so}
	if operation == "serve-live-independent" {
		if p.independent == nil || p.retention == nil {
			return ErrBindingMismatch
		}
		pr, pw, e := os.Pipe()
		if e != nil {
			return e
		}
		sr, sw, e := os.Pipe()
		if e != nil {
			commissionedCloseFiles(pr, pw)
			return e
		}
		defer commissionedCloseFiles(sr, pw)
		extra = append(extra, sr, pw)
		p.retentionDone = make(chan error, 1)
		go func() {
			e := serveCommissionedRetentionSource(p.ctx, p.retention, pr, sw)
			if !p.closing.Load() {
				p.cancel()
			}
			p.retentionDone <- e
		}()
	} else if p.independent != nil {
		return ErrBindingMismatch
	}
	p.source, e = startCommissionedRoleChild(p.ctx, p.sourceWorker, "source", p.sourceRoot, operation, extra, role)
	if e != nil {
		return e
	}
	p.watch(p.source)
	if e = p.source.send(p.ctx, body, commissionedSourceBootstrapMax); e != nil {
		return e
	}
	return nil
}
func (p *commissionedPairLauncher) validateSourceReady(cfg commissionedSourceBootstrap, ready commissionedSourceReady) error {
	pins := p.sourcePins
	if ready.Op != "source_ready" || ready.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || ready.SourceConfig.SourcePin != pins[0] || ready.Issuer != pins[1] || ready.SourceConfig.AnchorPin != pins[2] || ready.SourceConfig.ClockPin != pins[3] || ready.ResultKey != pins[4] || ready.SourceConfig.SourceOperator != cfg.Route.Key.SourceOperator || ready.SourceConfig.Profile != cfg.Route.Key.Profile || ready.Revision == 0 || ready.SourceConfig.Scope == ([32]byte{}) {
		return ErrBindingMismatch
	}
	kid := sha256.Sum256(pins[4][:])
	if !bytes.Equal(ready.ResultKID, kid[:]) {
		return ErrBindingMismatch
	}
	addr, e := url.Parse(ready.Endpoint)
	if e != nil || addr.Scheme != "https" || addr.User != nil || addr.Path != "" || addr.RawQuery != "" || addr.Fragment != "" {
		return ErrBindingMismatch
	}
	ap, e := netip.ParseAddrPort(addr.Host)
	if e != nil || !ap.Addr().Is4() || !ap.Addr().IsLoopback() || ap.Port() < 1024 {
		return ErrBindingMismatch
	}
	if !commissionedReadyCertificate(ready.TLS, pins[6], "localhost") {
		return ErrBindingMismatch
	}
	return nil
}
func (p *commissionedPairLauncher) StartSource(cfg commissionedSourceBootstrap) (ready commissionedSourceReady, result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.liveMode || p.independent != nil || !p.sourceConfigMatches(cfg) {
		return ready, ErrBindingMismatch
	}
	defer func() {
		if result != nil {
			p.cancel()
		}
	}()
	if e := p.startSourceChildLocked("serve", p.role, cfg); e != nil {
		return ready, e
	}
	if e := p.source.recv(p.ctx, &ready, commissionedSourceBootstrapMax, 20*time.Second); e != nil {
		return ready, e
	}
	if e := p.validateSourceReady(cfg, ready); e != nil {
		return ready, e
	}
	p.sourceReady = true
	return ready, nil
}
func commissionedReadyCertificate(raw []byte, pin [32]byte, name string) bool {
	if len(raw) == 0 || len(raw) > 4096 {
		return false
	}
	cert, e := x509.ParseCertificate(raw)
	if e != nil {
		return false
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	now := time.Now()
	return ok && bytes.Equal(pub, pin[:]) && cert.VerifyHostname(name) == nil && now.After(cert.NotBefore) && now.Before(cert.NotAfter) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}
func (p *commissionedPairLauncher) LaunchGateway(ctx context.Context, profile wirepeer.RoadmapAuthorityV3Profile, route wirepeer.RoadmapCommissionedRouteScope, origin netip.AddrPort, ids []string) (endpoint netip.AddrPort, der []byte, result error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || p.ctx.Err() != nil || !p.sourceReady || p.gateway != nil || profile.Gateway != p.gatewayPins.Receipt {
		return endpoint, nil, ErrBindingMismatch
	}
	defer func() {
		commissionedCloseFiles(p.gatewayRead, p.gatewayWrite)
		if result != nil {
			p.cancel()
		}
	}()
	var e error
	p.gateway, e = startCommissionedRoleChild(p.ctx, p.gatewayWorker, "gateway", p.gatewayRoot, "serve", []*os.File{p.gatewayRead, p.gatewayWrite}, "")
	if e != nil {
		return endpoint, nil, e
	}
	p.watch(p.gateway)
	if e = p.gateway.send(p.ctx, commissionedGatewayBootstrap{Profile: profile, Route: route, Listen: netip.MustParseAddrPort("127.0.0.1:0"), Origin: origin, Pins: p.gatewayPins, TraceIDs: ids}, commissionedSourceBootstrapMax); e != nil {
		return endpoint, nil, e
	}
	var r commissionedGatewayReady
	if e = p.gateway.recv(p.ctx, &r, commissionedSourceBootstrapMax, 20*time.Second); e != nil {
		return endpoint, nil, e
	}
	if r.Op != "gateway_ready" || r.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || r.Pins != p.gatewayPins || r.PID != p.gateway.cmd.Process.Pid || r.PID == os.Getpid() || r.PID == p.source.cmd.Process.Pid || r.TLSHash != sha256.Sum256(r.TLS) || !commissionedReadyCertificate(r.TLS, p.gatewayPins.TLS, route.DestinationEdge) {
		return endpoint, nil, ErrBindingMismatch
	}
	endpoint, e = netip.ParseAddrPort(r.Endpoint)
	if e != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsLoopback() || endpoint.Port() < 1024 {
		return endpoint, nil, ErrBindingMismatch
	}
	p.gatewayReady = true
	return endpoint, r.TLS, nil
}
func (p *commissionedPairLauncher) adminLocked(q commissionedAdminCommand) (r commissionedAdminReply, result error) {
	if p.ctx.Err() != nil || !p.sourceReady || q.Seq != 0 || q.Profile != "" || p.source.seq >= commissionedAdminMaxCommands {
		return r, ErrInvalidAuthority
	}
	expected := map[string][]string{"status": {"status"}, "grant": {"grant_applied"}, "revoke": {"revocation_pending", "revoked"}, "exit": {"bye"}}[q.Op]
	if len(expected) == 0 {
		return r, ErrInvalidAuthority
	}
	p.source.seq++
	q.Seq = p.source.seq
	q.Profile = wirepeer.RoadmapAuthorityV3CommissionedProfileName
	defer func() {
		if result != nil {
			p.cancel()
		}
	}()
	if e := p.source.send(p.ctx, q, commissionedAdminMaxLine); e != nil {
		return r, e
	}
	if e := p.source.recv(p.ctx, &r, commissionedGatewayMaxLine, 5*time.Second); e != nil {
		return r, e
	}
	if r.Seq != q.Seq || r.Profile != q.Profile || len(r.Rows) > 32 {
		return r, ErrBindingMismatch
	}
	if r.Op == "rejected" {
		return r, nil
	}
	for _, op := range expected {
		if r.Op == op {
			return r, nil
		}
	}
	return r, ErrBindingMismatch
}
func (p *commissionedPairLauncher) Admin(q commissionedAdminCommand) (commissionedAdminReply, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.liveMode || p.closing.Load() || !p.gatewayReady || q.Op == "exit" {
		return commissionedAdminReply{}, ErrInvalidAuthority
	}
	return p.adminLocked(q)
}
func (p *commissionedPairLauncher) gatewayLocked(q commissionedGatewaySupervisorCommand, expect string) (r commissionedGatewaySupervisorReply, result error) {
	if p.ctx.Err() != nil || !p.gatewayReady || q.Seq != 0 || q.Profile != "" || p.gateway.seq >= commissionedAdminMaxCommands {
		return r, ErrInvalidAuthority
	}
	p.gateway.seq++
	q.Seq = p.gateway.seq
	q.Profile = wirepeer.RoadmapAuthorityV3CommissionedProfileName
	valid := false
	defer func() {
		if !valid {
			p.cancel()
		}
	}()
	if e := p.gateway.send(p.ctx, q, commissionedGatewayMaxLine); e != nil {
		return r, e
	}
	if e := p.gateway.recv(p.ctx, &r, commissionedGatewayMaxLine, 5*time.Second); e != nil {
		return r, e
	}
	if r.Seq != q.Seq || r.Profile != q.Profile {
		return r, ErrBindingMismatch
	}
	if r.Op == "rejected" {
		valid = true
		return r, ErrBindingMismatch
	}
	if r.Op != expect {
		return r, ErrBindingMismatch
	}
	valid = true
	return r, nil
}
func (p *commissionedPairLauncher) Gateway(q commissionedGatewaySupervisorCommand, expect string) (commissionedGatewaySupervisorReply, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing.Load() || q.Op == "exit" {
		return commissionedGatewaySupervisorReply{}, ErrInvalidAuthority
	}
	return p.gatewayLocked(q, expect)
}
func (p *commissionedPairLauncher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.liveMode || p.closing.Swap(true) {
		return ErrInvalidAuthority
	}
	defer p.cancel()
	if !p.gatewayReady || !p.sourceReady {
		return ErrInvalidAuthority
	}
	if _, e := p.gatewayLocked(commissionedGatewaySupervisorCommand{Op: "exit"}, "bye"); e != nil {
		return e
	}
	if e := p.gateway.wait(p.ctx); e != nil {
		return e
	}
	r, e := p.adminLocked(commissionedAdminCommand{Op: "exit"})
	if e != nil || r.Op != "bye" {
		return errors.Join(ErrBindingMismatch, e)
	}
	return p.source.wait(p.ctx)
}
func (p *commissionedPairLauncher) Abort() {
	p.cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closing.Store(true)
	commissionedCloseFiles(p.gatewayRead, p.gatewayWrite)
	if p.retention != nil {
		p.retention.abort()
	}
	if p.retentionDone != nil {
		<-p.retentionDone
		p.retentionDone = nil
	}
	for _, c := range []*commissionedRoleChild{p.gateway, p.source} {
		if c != nil {
			commissionedCloseFiles(c.in, c.out)
			<-c.done
		}
	}
}
