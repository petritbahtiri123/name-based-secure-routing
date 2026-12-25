//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Lab acceptance driver; no client private keys or grants are returned here.
// The hooks drive actual separately pinned processes through their private IPC.
type HeldApplicationEvidence struct {
	Target                                                                                                                             int
	Owners                                                                                                                             [2][32]byte
	Original                                                                                                                           [2]HeldLabStreamIdentity
	RevokedOriginal, UnaffectedOriginal, UnaffectedNew                                                                                 HeldLabStreamIdentity
	RevisionBefore, RevisionAfter                                                                                                      uint64
	SiblingGrantUnchanged, GatewayContinuity, ExplicitRemoteReset, ExplicitChannelDenial, ExplicitFreshTLSRejection, SignedFreshDenial bool
	OriginReceiptCount                                                                                                                 int
	RevokeToObservedResetMilliseconds                                                                                                  int64
}
type HeldApplicationProcessHooks struct {
	Report                                          func(HeldApplicationEvidence)
	Launch                                          func(context.Context, RoadmapAuthorityV3Profile, RoadmapCommissionedRouteScope, netip.AddrPort, []string) (netip.AddrPort, []byte, error)
	Head                                            func([32]byte) ([32]byte, uint64, RoadmapAuthorityV3Row, error)
	Terminal                                        func(RoadmapAuthorityV3Terminal) error
	VerifyLive                                      func() error
	Grant, Revoke, CheckDenied, Denied, FreshDenied func(int) error
	Open                                            func(int, HeldLabApplicationConfig, string) (HeldLabStreamIdentity, error)
	Read                                            func(int, string) (HeldLabStreamIdentity, error)
	Additional                                      func(int, string) (HeldLabStreamIdentity, error)
}

func RoadmapHeldApplicationProcessLab(ctx context.Context, c RoadmapACPRetentionConfigV2, policy, gateway, issuer [32]byte, owners [2][32]byte, target int, h HeldApplicationProcessHooks) error {
	if ctx == nil || ctx.Err() != nil || target < 0 || target > 1 || owners[0] == owners[1] || h.Launch == nil || h.Head == nil || h.Terminal == nil || h.VerifyLive == nil || h.Grant == nil || h.Revoke == nil || h.CheckDenied == nil || h.Denied == nil || h.FreshDenied == nil || h.Open == nil || h.Read == nil || h.Additional == nil {
		return errLiveLab
	}
	op, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	defer clear(key)
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	p := RoadmapAuthorityV3Profile{Version: authorityV3CommissionedProfileName, Installation: randomFixtureID(), Scope: c.Scope, GatewayScope: coldScopeDigest(scope), Policy: policy, SourceOperator: c.SourceOperator, SourceProfile: c.Profile, Service: scope.service, Operator: [32]byte(op), Gateway: gateway, Issuer: issuer, Source: c.SourcePin, Anchor: c.AnchorPin, Clock: c.ClockPin, OwnerCount: 2}
	copy(p.WideOwners[:], owners[:])
	sort.Slice(p.WideOwners[:2], func(i, j int) bool { return bytes.Compare(p.WideOwners[i][:], p.WideOwners[j][:]) < 0 })
	if _, e = authorityV3ProfilePin(p); e != nil {
		return e
	}
	id := func(i, slot int) string { return fmt.Sprintf("%032x", i*64+slot+1) }
	keep := 1 - target
	allowed := []string{id(0, 0), id(1, 0), id(keep, 63)}
	middle, release := make(chan struct{}), make(chan struct{})
	originCtx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	seen := map[string]int{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trace := r.Header.Get("X-NBSR-Lab-Request-ID")
		mu.Lock()
		seen[trace]++
		mu.Unlock()
		w.Header().Set("Content-Length", fmt.Sprint(3+len(trace)))
		_, _ = io.WriteString(w, "P"+trace)
		w.(http.Flusher).Flush()
		select {
		case <-middle:
			_, _ = io.WriteString(w, "M")
			w.(http.Flusher).Flush()
		case <-originCtx.Done():
			return
		case <-r.Context().Done():
			return
		}
		select {
		case <-release:
			_, _ = io.WriteString(w, "Q")
		case <-originCtx.Done():
		case <-r.Context().Done():
		}
	}))
	defer origin.Close()
	defer cancel()
	route := RoadmapCommissionedRouteScope{SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, Service: scope.service, IssuerKID: scope.issuerKID, Port: scope.port}
	endpoint, der, e := h.Launch(ctx, p, route, netip.MustParseAddrPort(origin.Listener.Addr().String()), allowed)
	if e != nil {
		return fmt.Errorf("shared gateway start: %w", e)
	}
	cfg := HeldLabApplicationConfig{Endpoint: endpoint.String(), TLS: der, TLSHash: sha256.Sum256(der), Route: route}
	if e = h.VerifyLive(); e != nil {
		return e
	}
	var ids [2]HeldLabStreamIdentity
	for i := range owners {
		_, rev, row, e := h.Head(owners[i])
		if e != nil || rev != 1 || !authorityV3Placeholder(p, row) {
			return errLiveLab
		}
		if e = h.CheckDenied(i); e != nil {
			return fmt.Errorf("pregrant denial: %w", e)
		}
	}
	for _, i := range []int{keep, target} {
		if e = h.Grant(i); e != nil {
			return fmt.Errorf("grant %d: %w", i, e)
		}
		ids[i], e = h.Open(i, cfg, id(i, 0))
		if e != nil {
			return fmt.Errorf("actual client open %d: %w", i, e)
		}
		if i == keep {

			if e = h.CheckDenied(target); e != nil {
				return fmt.Errorf("ungranted sibling: %w", e)
			}
		}
	}
	if ids[0].Session == ids[1].Session || ids[0].Channel == ids[1].Channel {
		return errLiveLab
	}
	var before [2]RoadmapAuthorityV3Row
	for i := range owners {
		_, _, row, e := h.Head(owners[i])
		if e != nil || row.Session != ids[i].Session || row.Channel != ids[i].Channel || row.Generation != 1 || row.Terminal {
			return errLiveLab
		}
		before[i] = row
	}
	close(middle)
	for i := range owners {
		got, e := h.Read(i, "M")
		if e != nil || got != ids[i] {
			return fmt.Errorf("ordered original stream %d: %w", i, errLiveLab)
		}
	}
	revokeStart := time.Now()
	if e = h.Revoke(target); e != nil {
		return fmt.Errorf("source revoke: %w", e)
	}
	pin, rev, row, e := h.Head(owners[target])
	if e != nil || row.Current != before[target].Current {
		return errLiveLab
	}
	term, e := signAuthorityV3Terminal(p, pin, row, rev+1, key)
	if e != nil {
		return e
	}
	bad := term
	bad.Signature[0] ^= 1
	if h.Terminal(bad) == nil {
		return errLiveLab
	}
	if e = h.Terminal(term); e != nil {
		return fmt.Errorf("target terminal: %w", e)
	}
	_, newRev, revoked, e := h.Head(owners[target])
	if e != nil || newRev != rev+1 || !revoked.Terminal {
		return errLiveLab
	}
	if h.Terminal(term) == nil {
		return errLiveLab
	}
	got, e := h.Read(target, "remote_reset")
	if e != nil || got != ids[target] {
		return fmt.Errorf("explicit target reset: %w", errLiveLab)
	}
	revokedID := got
	revokeMS := time.Since(revokeStart).Milliseconds()
	if e = h.Denied(target); e != nil {
		return fmt.Errorf("old channel new-use denial: %w", e)
	}
	if e = h.FreshDenied(target); e != nil {
		return fmt.Errorf("fresh same-leaf TLS denial: %w", e)
	}
	if e = h.CheckDenied(target); e != nil {
		return fmt.Errorf("fresh ACP denial: %w", e)
	}
	close(release)
	got, e = h.Read(keep, "Q")
	if e != nil || got != ids[keep] {
		return fmt.Errorf("same sibling original stream: %w", errLiveLab)
	}
	extra, e := h.Additional(keep, id(keep, 63))
	if e != nil || extra.Session != ids[keep].Session || extra.Channel != ids[keep].Channel || extra.Stream == ids[keep].Stream {
		return fmt.Errorf("fresh sibling stream: %w", errLiveLab)
	}
	_, siblingRev, sibling, e := h.Head(owners[keep])
	if e != nil || siblingRev != newRev || sibling.Terminal || sibling.Current != before[keep].Current || sibling.Generation != before[keep].Generation || sibling.Session != before[keep].Session || sibling.Channel != before[keep].Channel || sibling.Binding != before[keep].Binding {
		return errLiveLab
	}
	if e = h.VerifyLive(); e != nil {
		return e
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(allowed) {
		return fmt.Errorf("unexpected origin receipt count: %w", errLiveLab)
	}
	for _, v := range allowed {
		if seen[v] != 1 {
			return errLiveLab
		}
	}
	if h.Report != nil {
		h.Report(HeldApplicationEvidence{Target: target, Owners: owners, Original: ids, RevokedOriginal: revokedID, UnaffectedOriginal: got, UnaffectedNew: extra, RevisionBefore: rev, RevisionAfter: newRev, SiblingGrantUnchanged: true, GatewayContinuity: true, ExplicitRemoteReset: true, ExplicitChannelDenial: true, ExplicitFreshTLSRejection: true, SignedFreshDenial: true, OriginReceiptCount: len(seen), RevokeToObservedResetMilliseconds: revokeMS})
	}
	return nil
}
