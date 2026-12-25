//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"github.com/quic-go/quic-go"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Test-only driver invokes the real external gateway through its supervisor
// adapter. It cannot access gateway memory or keys.
type RoadmapCommissionedGatewayProcessHooks struct {
	Launch   func(context.Context, RoadmapAuthorityV3Profile, RoadmapCommissionedRouteScope, netip.AddrPort, []string) (netip.AddrPort, []byte, error)
	Head     func([32]byte) ([32]byte, uint64, RoadmapAuthorityV3Row, error)
	First    func([32]byte, [32]byte, []byte, []byte) error
	Renew    func([32]byte, RoadmapCommissionedSignedRenewal, []byte) (RoadmapAuthorityV3Outcome, error)
	Terminal func(RoadmapAuthorityV3Terminal) error
}

func RoadmapCommissionedGatewayProcessLab(ctx context.Context, root string, issuer [32]byte, ids [][32]byte, target int, issue func(context.Context, [32]byte, [32]byte) ([]byte, error), before func(context.Context, [32]byte, [32]byte) error, h RoadmapAuthorityV3JoinHooks, g RoadmapCommissionedGatewayProcessHooks) error {
	if len(ids) != 2 || target < 0 || target > 1 || ids[0] == ids[1] || ctx.Err() != nil || g.Launch == nil || g.Head == nil || g.First == nil || g.Renew == nil || g.Terminal == nil {
		return errLiveLab
	}
	op, operator, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	defer clear(operator)
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	p := RoadmapAuthorityV3Profile{Version: authorityV3CommissionedProfileName, Installation: randomFixtureID(), Scope: h.Config.Scope, GatewayScope: coldScopeDigest(scope), Policy: h.Policy, SourceOperator: h.Config.SourceOperator, SourceProfile: h.Config.Profile, Service: scope.service, Operator: [32]byte(op), Gateway: h.GatewayPin, Issuer: issuer, Source: h.Config.SourcePin, Anchor: h.Config.AnchorPin, Clock: h.Config.ClockPin, OwnerCount: 2}
	copy(p.WideOwners[:], ids)
	sort.Slice(p.WideOwners[:2], func(i, j int) bool { return bytes.Compare(p.WideOwners[i][:], p.WideOwners[j][:]) < 0 })
	if _, e = authorityV3ProfilePin(p); e != nil {
		return e
	}
	id := func(i, slot int) string { return fmt.Sprintf("%032x", i*64+slot+1) }
	allowed := []string{id(0, 0), id(1, 0), id(1-target, 63)}
	middle, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	seen := map[string]int{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request := r.Header.Get("X-NBSR-Lab-Request-ID")
		mu.Lock()
		seen[request]++
		mu.Unlock()
		w.Header().Set("Content-Length", fmt.Sprint(3+len(request)))
		_, _ = io.WriteString(w, "P"+request)
		w.(http.Flusher).Flush()
		select {
		case <-middle:
			_, _ = io.WriteString(w, "M")
			w.(http.Flusher).Flush()
		case <-ctx.Done():
			return
		case <-r.Context().Done():
			return
		}
		select {
		case <-release:
			_, _ = io.WriteString(w, "Q")
		case <-ctx.Done():
		case <-r.Context().Done():
		}
	}))
	defer origin.Close()
	route := RoadmapCommissionedRouteScope{SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, Service: scope.service, IssuerKID: scope.issuerKID, Port: scope.port}
	endpoint, der, e := g.Launch(ctx, p, route, netip.MustParseAddrPort(origin.Listener.Addr().String()), allowed)
	if e != nil {
		return fmt.Errorf("gateway process launch: %w", e)
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil || cert.VerifyHostname(scope.destinationEdge) != nil || !endpoint.Addr().IsLoopback() {
		return errLiveLab
	}
	server := tls.Certificate{Certificate: [][]byte{der}, Leaf: cert}
	var clients [2]*liveClientFixture
	var streams [2]*splitMultiActiveStream
	var wires [2][]byte
	var prior int64
	defer func() {
		for _, s := range streams {
			if s != nil {
				s.close()
			}
		}
		for _, w := range wires {
			clear(w)
		}
	}()
	for i := range ids {
		c, e := makeLiveClientForScope(filepath.Join(root), fmt.Sprintf("gateway-process-client-%d", i), server, 4*time.Minute, scope)
		if e != nil {
			return e
		}
		clients[i] = c
		proof := c.public()
		ready := c.ready
		ready.Endpoint = endpoint.String()
		c.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: scope.service}, Transport: &roadmapEndpoint{scope: scope, ready: ready, policy: ingressPolicy{issuer: issuer[:], proof: proof[:], scope: &scope}, proof: c.proof, cert: c.tls.Leaf}}
		if !sharedACPDenied(ctx, c) {
			return fmt.Errorf("pregrant TLS: %w", errLiveLab)
		}
		_, rev, row, e := g.Head(ids[i])
		if e != nil || rev != 1 || !authorityV3Placeholder(p, row) {
			return errLiveLab
		}
	}
	for _, i := range []int{1 - target, target} {
		c := clients[i]
		proof := c.public()
		wire, e := issue(ctx, ids[i], proof)
		if e != nil {
			return e
		}
		wires[i] = wire
		bad := proof
		bad[0] ^= 1
		if g.First(ids[i], bad, c.tls.Certificate[0], wire) == nil {
			return errLiveLab
		}
		if e = g.First(ids[i], proof, c.tls.Certificate[0], wire); e != nil {
			return fmt.Errorf("first grant %d: %w", i, e)
		}
		c.client.Transport.wire = wire
		c.client.Transport.policy.digest = sha256.Sum256(wire)
		stream, e := splitMultiOpen(ctx, c.client, id(i, 0))
		if e != nil {
			return fmt.Errorf("open %d: %w", i, e)
		}
		streams[i] = stream
		var b [1]byte
		if _, e = io.ReadFull(stream.body, b[:]); e != nil || b[0] != 'P' || stream64ReadID(stream.body, id(i, 0)) != nil {
			return errLiveLab
		}
		if i == 1-target && !sharedACPDenied(ctx, clients[target]) {
			return errLiveLab
		}
	}
	var original [2]RoadmapAuthorityV3Row
	for i, stream := range streams {
		_, _, row, e := g.Head(ids[i])
		if e != nil {
			return e
		}
		original[i] = row
		prior = max(prior, row.Deadline)
		sid, cid := stream.peer.config.SessionID, stream.channel.ChannelID()
		material, e := stream.peer.client.ExportKeyingMaterial(renewalLabBindingContext(p.Installation, sid, cid, sha256.Sum256(wires[i])))
		if e != nil || row.Session != sid || row.Channel != cid || row.Binding != sha256.Sum256(material) {
			return errLiveLab
		}
		clear(material)
		expires := uint64(time.Now().Unix() + 100)
		wire, e := h.Issue(ctx, row.Owner, row.Current, row.Generation, expires)
		if e != nil {
			return e
		}
		req := renewalLabRequest{Installation: p.Installation, Device: row.Device, Proof: row.Proof, Binding: row.Binding, Service: p.Service, Session: row.Session, Channel: row.Channel, Previous: row.Current, Request: randomFixtureID(), Generation: row.Generation, Seconds: 101}
		signed, e := signRenewalLabRequest(req, clients[i].proof)
		if e != nil {
			return e
		}
		bad := signed
		bad.Signature[0] ^= 1
		if _, e = g.Renew(row.Device, bad, wire); e == nil {
			return errLiveLab
		}
		outcome, e := g.Renew(row.Device, signed, wire)
		if e != nil || outcome.Body.Applied.Body.Decision.Successor != sha256.Sum256(wire) {
			return fmt.Errorf("renew %d: %w", i, errors.Join(errLiveLab, e))
		}
		_, _, next, e := g.Head(ids[i])
		if e != nil || next.Generation != 2 || next.Current != sha256.Sum256(wire) || next.Session != row.Session || next.Channel != row.Channel {
			return errLiveLab
		}
		clear(wires[i])
		wires[i] = wire
	}
	timer := time.NewTimer(max(0, time.Until(time.Unix(prior+1, 0))))
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		return ctx.Err()
	}
	close(middle)
	for _, s := range streams {
		var b [1]byte
		if _, e = io.ReadFull(s.body, b[:]); e != nil || b[0] != 'M' {
			return fmt.Errorf("old deadline original stream: %w", errLiveLab)
		}
	}
	pin, rev, row, e := g.Head(ids[target])
	if e != nil {
		return e
	}
	if e = before(ctx, row.Owner, row.Current); e != nil {
		return e
	}
	terminal, e := signAuthorityV3Terminal(p, pin, row, rev+1, operator)
	if e != nil {
		return e
	}
	invalid := terminal
	invalid.Signature[0] ^= 1
	if g.Terminal(invalid) == nil {
		return errLiveLab
	}
	_, oldRev, _, e := g.Head(ids[1-target])
	if e != nil || oldRev != rev {
		return errLiveLab
	}
	if e = g.Terminal(terminal); e != nil {
		return fmt.Errorf("terminal: %w", e)
	}
	if g.Terminal(terminal) == nil {
		return errLiveLab
	}
	_, newRev, revoked, e := g.Head(ids[target])
	if e != nil || newRev != rev+1 || !revoked.Terminal {
		return errLiveLab
	}
	var m [1]byte
	n, e := streams[target].body.Read(m[:])
	var reset *quic.StreamError
	if n != 0 || !errors.As(e, &reset) || !reset.Remote {
		return fmt.Errorf("explicit remote revocation reset: %w", errLiveLab)
	}
	probe, cancel := context.WithTimeout(ctx, time.Second)
	raw, credit, e := compactV3ProbeCredit(probe, streams[target].channel, 63)
	if raw != nil {
		raw.Close()
	}
	cancel()
	if e != nil || credit != 1 {
		return fmt.Errorf("target new use: %w", errLiveLab)
	}
	ct := clients[target]
	ct.client.Transport.wire = wires[target]
	ct.client.Transport.policy.digest = sha256.Sum256(wires[target])
	if !sharedACPDenied(ctx, ct) {
		return errLiveLab
	}
	sibling := streams[1-target]
	_, _, keep, e := g.Head(ids[1-target])
	if e != nil || keep.Terminal || keep.Session != original[1-target].Session || keep.Channel != original[1-target].Channel || keep.Generation != 2 {
		return errLiveLab
	}
	close(release)
	got, e := io.ReadAll(sibling.body)
	if e != nil || string(got) != "Q" {
		return fmt.Errorf("sibling original stream: %w", errLiveLab)
	}
	app, e := stream64Open(ctx, sibling.channel, 63, scope.service, id(1-target, 63))
	if e != nil {
		return e
	}
	defer app.body.Close()
	if app.raw.StreamID() == sibling.stream.StreamID() {
		return errLiveLab
	}
	got, e = io.ReadAll(app.body)
	if e != nil || string(got) != "MQ" {
		return errLiveLab
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 {
		return fmt.Errorf("origin count: %w", errLiveLab)
	}
	for _, v := range allowed {
		if seen[v] != 1 {
			return errLiveLab
		}
	}
	return nil
}
