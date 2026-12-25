//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/quic-go/quic-go"
)

// Joined isolated source role: initial and successor grants are supplied by
// the authenticated ACP provider; only source-side code holds its signing key.
type RoadmapAuthorityV3JoinHooks struct {
	Commission func(context.Context, RoadmapAuthorityV3Profile) (RoadmapAuthorityV3Commission, RoadmapACPRetentionFloorV2, error)
	FirstGrant func(context.Context, string, RoadmapAuthorityV3Profile, [32]byte, RoadmapAuthorityV3Row, int64) (RoadmapAuthorityV3FirstGrant, RoadmapACPRetentionFloorV2, error)

	EnduranceSeconds uint64 // explicit 90s preflight or 28800s elapsed lab
	HardDeadline     func(context.Context, [32]byte) (uint64, error)
	Expired          func(context.Context, [32]byte, [32]byte, uint64) error

	RefillBad          bool  // explicit wrong-channel/epoch control fixture
	RefillLoss         bool  // explicit lost refill grant fixture; never enabled by default
	Refill             bool  // explicit multi-epoch stream64 lab
	Stream64           bool  // explicit signed fixture profile; old profiles unchanged
	Failure            uint8 // 0 normal, 1 source not committed, 2 valid late source ACK
	BeforePending      func(context.Context, [32]byte, [32]byte, [32]byte) error
	PendingTerminal    func(context.Context, string, RoadmapAuthorityV3Profile, [32]byte, RoadmapAuthorityV3Applied, RoadmapAuthorityV3Terminal) error
	Rounds             uint64 // only 1 or 65 (two owners), bounded functional rehearsal
	Config             RoadmapACPRetentionConfigV2
	Policy, GatewayPin [32]byte
	OpenGateway        func() (ed25519.PrivateKey, error)
	Issue              func(context.Context, [32]byte, [32]byte, uint64, uint64) ([]byte, error)
	Initial            func(context.Context, RoadmapAuthorityV3Profile, []RoadmapAuthorityV3Row) ([]RoadmapAuthorityV3Initial, RoadmapACPRetentionFloorV2, error)
	Confirm            authorityV3SourceConfirm
	Terminal           func(context.Context, string, RoadmapAuthorityV3Profile, [32]byte, RoadmapAuthorityV3Terminal, [32]byte, [32]byte) error
}

// RoadmapAuthorityV3Joined is a bounded, actual-transport integration lab.
// The source is authenticated HTTP2 ACP supplied by the caller; separate
// source/gateway signing roles share a test process, not a physical domain.
func RoadmapAuthorityV3Joined(ctx context.Context, root string, issuer [32]byte, ids [][32]byte, target int, issue func(context.Context, [32]byte, [32]byte) ([]byte, error), before func(context.Context, [32]byte, [32]byte) error, h RoadmapAuthorityV3JoinHooks) error {
	n := len(ids)
	wide := n == 30
	if ctx == nil || ctx.Err() != nil || (n != 2 && !wide) || target < 0 || target >= n || ids[0] == ids[1] || issuer == ([32]byte{}) || !validRoadmapRetentionConfigV2(h.Config) || h.OpenGateway == nil || h.Issue == nil || h.Initial == nil || h.Confirm == nil || h.Terminal == nil || issue == nil || before == nil {
		return errLiveLab
	}
	rounds := h.Rounds
	if rounds == 0 {
		rounds = 1
	}
	if rounds != 1 && rounds != 65 {
		return errLiveLab
	}
	scale := rounds == 65
	endurance := h.EnduranceSeconds != 0
	commissioned := h.Commission != nil || h.FirstGrant != nil
	if commissioned {
		if h.Commission == nil || h.FirstGrant == nil || h.HardDeadline == nil || wide || scale || endurance || h.Stream64 || h.Refill || h.Failure != 0 {
			return errLiveLab
		}
		h.Stream64 = true
	}
	ttl, margin := uint64(30), uint64(10)
	if h.EnduranceSeconds == 28800 {
		ttl, margin = 180, 35
	}
	if endurance {
		if (h.EnduranceSeconds != 90 && h.EnduranceSeconds != 28800) || h.HardDeadline == nil || h.Expired == nil || wide || scale || h.Stream64 || h.Refill || h.Failure != 0 {
			return errLiveLab
		}
		rounds = 255
		h.Stream64, h.Refill = true, true
	}
	lifetime := 3 * time.Minute
	if commissioned {
		lifetime = 4 * time.Minute
	}
	if endurance {
		lifetime = time.Duration(h.EnduranceSeconds)*time.Second + 5*time.Minute
	}

	if ((h.RefillLoss || h.RefillBad) && !h.Refill) || (h.RefillLoss && h.RefillBad) || (h.Refill && (!h.Stream64 || wide)) || ((wide || h.Stream64) && scale) || h.Failure > 2 || (h.Failure != 0 && (wide || h.Stream64 || scale || h.BeforePending == nil || h.PendingTerminal == nil)) {
		return errLiveLab
	}
	gkey, e := h.OpenGateway()
	if e != nil {
		return e
	}
	defer clear(gkey)
	if len(gkey) != ed25519.PrivateKeySize || [32]byte(gkey.Public().(ed25519.PublicKey)) != h.GatewayPin {
		return errLiveLab
	}
	op, operator, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	defer clear(operator)
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	c := h.Config
	p := compactRetentionProfileV3{Version: compactV3ProfileName, Installation: randomFixtureID(), Scope: c.Scope, GatewayScope: coldScopeDigest(scope), Policy: h.Policy, SourceOperator: c.SourceOperator, SourceProfile: c.Profile, Service: scope.service, Operator: [32]byte(op), Gateway: h.GatewayPin, Issuer: issuer, Source: c.SourcePin, Anchor: c.AnchorPin, Clock: c.ClockPin, OwnerCount: uint8(n)}
	if wide {
		p.Version = authorityV3WideProfileName
	}
	if h.Stream64 {
		p.Version = authorityV3Stream64ProfileName
	}
	if h.Refill {
		p.Version = authorityV3RefillProfileName
	}
	if commissioned {
		p.Version = authorityV3CommissionedProfileName
	}
	owners := authorityV3Owners(&p)
	copy(owners, ids)
	sort.Slice(owners[:n], func(i, j int) bool { return bytes.Compare(owners[i][:], owners[j][:]) < 0 })
	if _, e = authorityV3ProfilePin(p); e != nil {
		return e
	}
	store := authorityV3Store{Dir: filepath.Join(root, "authority-v3")}
	if e = os.Mkdir(store.Dir, 0700); e != nil {
		return e
	}
	gate := &liveLabGate{installation: p.Installation, operator: op, capacity: n, commissioned: &scope, authorityV3Renewal: &authorityV3RenewableGate{Store: store, Profile: p, Key: gkey}}
	var lostDigest atomic.Pointer[[32]byte]
	var lostCount atomic.Int32
	if h.RefillLoss {
		gate.authorityV3Renewal.refillDrop = func(digest [32]byte, epoch uint64) bool {
			expected := lostDigest.Load()
			if expected == nil || digest != *expected || epoch != 2 {
				return false
			}
			lostCount.Add(1)
			return true
		}
	}
	server, e := fixtureLeafUntil(scope.destinationEdge, x509.ExtKeyUsageServerAuth, lifetime)
	if e != nil {
		return e
	}
	var hits atomic.Int32
	var originMu sync.Mutex
	originSeen := map[string]int{}
	requestID := func(owner, slot int) string {
		if h.Refill {
			return fmt.Sprintf("%032x", owner*256+slot+1)
		}
		if h.Stream64 {
			return fmt.Sprintf("%032x", owner*authorityV3Stream64Slots+slot+1)
		}
		return fmt.Sprintf("%032x", owner+1)
	}
	allowedIDs := map[string]bool{}
	shortIDs := map[string]bool{}
	var trace func(*http.Request) (string, bool)
	if commissioned {
		for i := 0; i < n; i++ {
			allowedIDs[requestID(i, 0)] = true
		}
		allowedIDs[requestID(1-target, 63)] = true
		trace = func(r *http.Request) (string, bool) {
			id := r.Header.Get("X-NBSR-Lab-Request-ID")
			return id, allowedIDs[id]
		}
	}
	if h.Stream64 && !endurance && !commissioned {
		for i := 0; i < n; i++ {
			if h.RefillLoss || h.RefillBad {
				allowedIDs[requestID(i, 0)] = true
				if i == target {
					for slot := 1; slot < 48; slot++ {
						id := requestID(i, slot)
						allowedIDs[id] = true
						shortIDs[id] = true
					}
				} else {
					allowedIDs[requestID(i, 64)] = true
				}
			} else if h.Refill {
				for slot := 0; slot <= 48; slot++ {
					id := requestID(i, slot)
					allowedIDs[id] = true
					if slot > 0 && slot < 48 {
						shortIDs[id] = true
					}
				}
				count := 62
				if i != target {
					count = 61
					allowedIDs[requestID(i, 128)] = true
				}
				for slot := 0; slot < count; slot++ {
					allowedIDs[requestID(i, 64+slot)] = true
				}
			} else {
				for slot := 0; slot < authorityV3Stream64Slots; slot++ {
					allowedIDs[requestID(i, slot)] = true
				}
			}
		}
		trace = func(r *http.Request) (string, bool) {
			id := r.Header.Get("X-NBSR-Lab-Request-ID")
			return id, allowedIDs[id]
		}
	}

	if endurance {
		for i := 0; i < n; i++ {
			allowedIDs[requestID(i, 0)] = true
		}
		trace = func(r *http.Request) (string, bool) {
			id := r.Header.Get("X-NBSR-Lab-Request-ID")
			return id, allowedIDs[id]
		}
	}
	middle, release := make(chan struct{}), make(chan struct{})
	var pulses []chan struct{}
	if scale || wide || endurance {
		count := rounds
		if endurance {
			count = h.EnduranceSeconds/8 + 2
		}
		if wide {
			count = 5
		}
		pulses = make([]chan struct{}, count)
		for i := range pulses {
			pulses[i] = make(chan struct{})
		}
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if h.Stream64 || endurance {
			id = r.Header.Get("X-NBSR-Lab-Request-ID")
			if !allowedIDs[id] {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			originMu.Lock()
			originSeen[id]++
			originMu.Unlock()
		}
		hits.Add(1)
		if h.Refill && shortIDs[id] {
			w.Header().Set("Content-Length", fmt.Sprint(1+len(id)))
			_, _ = io.WriteString(w, "P"+id)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(3+len(pulses)+len(id)))
		_, _ = io.WriteString(w, "P"+id)
		w.(http.Flusher).Flush()
		for _, pulse := range pulses {
			select {
			case <-pulse:
				_, _ = io.WriteString(w, "R")
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
		select {
		case <-middle:
			_, _ = io.WriteString(w, "M")
			w.(http.Flusher).Flush()
		case <-r.Context().Done():
			return
		case <-ctx.Done():
			return
		}
		select {
		case <-release:
			_, _ = io.WriteString(w, "Q")
		case <-r.Context().Done():
		case <-ctx.Done():
		}
	}))
	defer origin.Close()
	var gateway *liveGatewayFixture
	var commissionedRuntime *RoadmapCommissionedGateway
	if commissioned {
		roster, f, e := h.Commission(ctx, p)
		if e != nil {
			return fmt.Errorf("source commissioning: %w", e)
		}
		route := RoadmapCommissionedRouteScope{SourceOperator: scope.sourceOperator, SourceEdge: scope.sourceEdge, DestinationOperator: scope.destinationOperator, DestinationEdge: scope.destinationEdge, Service: scope.service, IssuerKID: scope.issuerKID, Port: scope.port}
		commissionedRuntime, e = StartRoadmapCommissionedGateway(ctx, RoadmapCommissionedGatewayConfig{StateDirectory: store.Dir, Profile: p, Commission: roster, Floor: f, GatewayKey: gkey, Route: route, Listen: netip.MustParseAddrPort("127.0.0.1:0"), Origin: netip.MustParseAddrPort(origin.Listener.Addr().String()), TLS: server, TLSCertificateSHA256: sha256.Sum256(server.Certificate[0]), Trace: trace})
		if e != nil {
			return fmt.Errorf("commissioned gateway runtime: %w", e)
		}
		defer commissionedRuntime.Close()
		gate, gateway = commissionedRuntime.gate, commissionedRuntime.listener
	} else {
		gateway, e = bindLiveGatewayAt(ctx, gate, netip.MustParseAddrPort("127.0.0.1:0"), server, issuer, netip.MustParseAddrPort(origin.Listener.Addr().String()), trace)
		if e != nil {
			return e
		}
		defer gateway.close()
	}
	renewGateway := gate.renewAuthorityV3
	revokeGateway := gate.revokeAuthorityV3
	if commissioned {
		renewGateway = commissionedRuntime.Renew
		revokeGateway = commissionedRuntime.ApplyTerminal
	}
	clients := make([]*liveClientFixture, n)
	artifacts := make([]authorityV3LiveArtifact, n)
	rows := make([]authorityV3Row, n)
	streams := make([]*splitMultiActiveStream, n)
	defer func() {
		for _, stream := range streams {
			if stream != nil {
				stream.close()
			}
		}
	}()
	openInitial := func(i int) error {
		stream, e := splitMultiOpen(ctx, clients[i].client, requestID(i, 0))
		if e != nil {
			return fmt.Errorf("initial QUIC stream: %w", e)
		}
		streams[i] = stream
		var marker [1]byte
		if _, e = io.ReadFull(stream.body, marker[:]); e != nil || marker[0] != 'P' {
			return fmt.Errorf("original origin bytes: %w", errLiveLab)
		}
		if h.Stream64 || endurance {
			return stream64ReadID(stream.body, requestID(i, 0))
		}
		return nil
	}
	var pin [32]byte
	if commissioned {
		var rev uint64
		pin, rev, _, e = commissionedRuntime.Head(ids[0])
		if e != nil || rev != 1 {
			return errLiveLab
		}
	}
	for i := range ids {
		dir := filepath.Join(root, fmt.Sprintf("client-%d", i))
		if e = os.Mkdir(dir, 0700); e != nil {
			return e
		}
		client, e := makeLiveClientForScope(dir, fmt.Sprintf("v3-%d", i), server, lifetime, scope)
		if e != nil {
			return e
		}
		clients[i] = client
		if commissioned {
			proof := client.public()
			ready := client.ready
			ready.Endpoint = gateway.listener.Addr().String()
			client.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: scope.service}, Transport: &roadmapEndpoint{scope: scope, ready: ready, policy: ingressPolicy{issuer: issuer[:], proof: proof[:], scope: &scope}, proof: client.proof, cert: client.tls.Leaf}}
			if !sharedACPDenied(ctx, client) {
				return fmt.Errorf("commissioned roster granted TLS: %w", errLiveLab)
			}
		}
	}
	grantOrder := make([]int, n)
	for i := range grantOrder {
		grantOrder[i] = i
	}
	if commissioned {
		grantOrder = []int{1 - target, target}
	}
	for _, i := range grantOrder {
		id, client := ids[i], clients[i]
		proof := client.public()
		wire, e := issue(ctx, id, proof)
		if e != nil {
			return fmt.Errorf("initial ACP issue: %w", e)
		}
		now := time.Now()
		grant, e := verifyACPCandidate(wire, issuer[:], scope, p.Policy, proof, now)
		if e != nil {
			return fmt.Errorf("initial ACP verification: %w", e)
		}
		owner := id
		b := liveBinding{Leaf: client.tls.Certificate[0], Proof: proof, Digest: grant.Digest, Expires: int64(grant.ExpiresAt), ACPOwner: &owner}
		hard := 120 * time.Second
		if scale || wide || h.Stream64 {
			hard = 160 * time.Second
		}
		rows[i] = authorityV3Row{Owner: id, Device: sha256.Sum256(b.Leaf), Proof: proof, Current: b.Digest, Generation: 1, Deadline: b.Expires, HardDeadline: min(client.tls.Leaf.NotAfter.Unix(), now.Add(hard).Unix())}
		if endurance || commissioned {
			exact, e := h.HardDeadline(ctx, id)
			if e != nil || exact <= grant.ExpiresAt || exact > uint64(client.tls.Leaf.NotAfter.Unix()) {
				return fmt.Errorf("exact hard deadline: %w", errors.Join(errLiveLab, e))
			}
			rows[i].HardDeadline = int64(exact)
		}
		artifacts[i] = authorityV3LiveArtifact{Binding: b, Grant: wire}
		ready := client.ready
		ready.Endpoint = gateway.listener.Addr().String()
		policy := ingressPolicy{issuer: issuer[:], proof: proof[:], digest: b.Digest, scope: &scope}
		client.client = &RoadmapRuntimeClient{Route: LocalHTTPRoute{Service: scope.service}, Transport: &roadmapEndpoint{scope: scope, ready: ready, policy: policy, wire: wire, proof: client.proof, cert: client.tls.Leaf}}
		if !sharedACPDenied(ctx, client) {
			return fmt.Errorf("pregrant not explicitly denied: %w", errLiveLab)
		}
		if commissioned {
			prior, proposed, e := commissionedRuntime.PrepareFirst(id, proof, b.Leaf, wire, uint64(rows[i].HardDeadline))
			if e != nil || proposed != rows[i] {
				return fmt.Errorf("gateway first candidate: %w", errors.Join(errLiveLab, e))
			}
			wrongProof := proof
			wrongProof[0] ^= 1
			badWire := bytes.Clone(wire)
			badWire[len(badWire)-1] ^= 1
			for _, bad := range []struct {
				owner, proof [32]byte
				wire         []byte
				hard         uint64
			}{
				{[32]byte{}, proof, wire, uint64(rows[i].HardDeadline)},
				{id, wrongProof, wire, uint64(rows[i].HardDeadline)},
				{id, proof, badWire, uint64(rows[i].HardDeadline)},
				{id, proof, wire, grant.ExpiresAt},
			} {
				if _, _, badErr := commissionedRuntime.PrepareFirst(bad.owner, bad.proof, b.Leaf, bad.wire, bad.hard); badErr == nil {
					return fmt.Errorf("invalid first candidate accepted: %w", errLiveLab)
				}
			}
			signed, f, e := h.FirstGrant(ctx, store.Dir, p, prior, proposed, int64(grant.NotBefore))
			if e != nil {
				return fmt.Errorf("source first grant: %w", e)
			}
			if e = commissionedRuntime.ApplyFirst(signed, f, artifacts[i].Binding.Leaf, artifacts[i].Grant); e != nil {
				return fmt.Errorf("gateway first grant: %w", e)
			}
			if e = openInitial(i); e != nil {
				return e
			}
			if i == 1-target && !sharedACPDenied(ctx, clients[target]) {
				return fmt.Errorf("sibling pregrant TLS not denied: %w", errLiveLab)
			}
		}
	}
	if h.RefillLoss {
		d := artifacts[target].Binding.Digest
		lostDigest.Store(&d)
	}
	if !commissioned {
		initial, floor, e := h.Initial(ctx, p, rows)
		if e != nil {
			return fmt.Errorf("source initial: %w", e)
		}
		pin, e = store.provision(p, initial, floor, gkey)
		if e != nil {
			return fmt.Errorf("independent bootstrap: %w", e)
		}
		if e = gate.installAuthorityV3Static(store, p, pin, artifacts); e != nil {
			return fmt.Errorf("independent install: %w", e)
		}
		for i := range clients {
			if e = openInitial(i); e != nil {
				return e
			}
		}
	}
	if h.RefillLoss || h.RefillBad {
		tstream := streams[target]
		for slot := 1; slot < 48; slot++ {
			a, e := stream64OpenEpoch(ctx, tstream.channel, 1, uint64(slot), scope.service, requestID(target, slot))
			if e != nil {
				return e
			}
			rest, e := io.ReadAll(a.body)
			a.body.Close()
			if e != nil || len(rest) != 0 {
				return errLiveLab
			}
		}
		if hits.Load() != 49 {
			return fmt.Errorf("before lost grant origin count: %w", errLiveLab)
		}
		c, cancel := context.WithTimeout(ctx, time.Second)
		var e error
		want := "lab credit refill ambiguous"
		count := int32(1)
		if h.RefillBad {
			want = "lab credit refill denied"
			count = 0
			if target == 0 {
				e = tstream.channel.RefillStreamCredits(c, 3)
			} else {
				wrong := tstream.channel.ChannelID()
				wrong[0] ^= 1
				e = tstream.peer.client.RefillStreamCredits(c, wrong, 2)
			}
		} else {
			e = tstream.channel.RefillStreamCredits(c, 2)
		}
		cancel()
		var remote *quic.ApplicationError
		if !errors.As(e, &remote) || !remote.Remote || remote.ErrorCode != 1 || remote.ErrorMessage != want || lostCount.Load() != count {
			return fmt.Errorf("lost refill grant not explicit: %w", errors.Join(errLiveLab, e))
		}
		if !sharedACPDenied(ctx, clients[target]) {
			return fmt.Errorf("lost refill restored initial grant: %w", errLiveLab)
		}
		sibling := streams[1-target]
		close(middle)
		close(release)
		rest, e := io.ReadAll(sibling.body)
		if e != nil || string(rest) != "MQ" {
			return fmt.Errorf("sibling loss continuity: %w", errors.Join(errLiveLab, e))
		}
		app, e := stream64OpenEpoch(ctx, sibling.channel, 1, 1, scope.service, requestID(1-target, 64))
		if e != nil {
			return e
		}
		defer app.body.Close()
		rest, e = io.ReadAll(app.body)
		if e != nil || string(rest) != "MQ" || hits.Load() != 50 {
			return errLiveLab
		}
		originMu.Lock()
		defer originMu.Unlock()
		if len(originSeen) != len(allowedIDs) {
			return errLiveLab
		}
		for id := range allowedIDs {
			if originSeen[id] != 1 {
				return errLiveLab
			}
		}
		return nil
	}
	extra := make([][]stream64LabApplication, n)
	// Fill every target tunnel to its exact signed 64-slot ceiling. In the
	// two-owner case leave one sibling slot for a post-revoke open.
	initialHits := int32(n)
	if h.Stream64 && !endurance && !commissioned {
		for i, s := range streams {
			if h.Refill {
				seen := map[quic.StreamID]bool{s.stream.StreamID(): true}
				for slot := 1; slot < 48; slot++ {
					app, e := stream64OpenEpoch(ctx, s.channel, 1, uint64(slot), scope.service, requestID(i, slot))
					if e != nil {
						return fmt.Errorf("refill short origin %d/%d: %w", i, slot, e)
					}
					rest, e := io.ReadAll(app.body)
					app.body.Close()
					if e != nil || len(rest) != 0 || seen[app.raw.StreamID()] {
						return errLiveLab
					}
					seen[app.raw.StreamID()] = true
					initialHits++
				}
				if e := s.channel.RefillStreamCredits(ctx, 2); e != nil {
					return fmt.Errorf("epoch2 grant owner%d: %w", i, e)
				}
				draining, e := stream64OpenEpoch(ctx, s.channel, 1, 48, scope.service, requestID(i, 48))
				if e != nil {
					return fmt.Errorf("draining unused credit: %w", e)
				}
				if seen[draining.raw.StreamID()] {
					return errLiveLab
				}
				seen[draining.raw.StreamID()] = true
				extra[i] = append(extra[i], draining)
				defer draining.body.Close()
				initialHits++
				count := 62
				if i != target {
					count = 61
				}
				for slot := 0; slot < count; slot++ {
					app, e := stream64OpenEpoch(ctx, s.channel, 2, uint64(slot), scope.service, requestID(i, 64+slot))
					if e != nil {
						return fmt.Errorf("epoch2 owner%d slot%d: %w", i, slot, e)
					}
					if seen[app.raw.StreamID()] {
						return errLiveLab
					}
					seen[app.raw.StreamID()] = true
					extra[i] = append(extra[i], app)
					defer app.body.Close()
					initialHits++
				}
				if e := stream64Denied(ctx, s.channel, 0, 2, s.channel.ChannelID()); e != nil {
					return e
				}
				wrong := s.channel.ChannelID()
				wrong[0] ^= 1
				if e := stream64Denied(ctx, s.channel, 63, 2, wrong); e != nil {
					return e
				}
				if e := stream64Denied(ctx, s.channel, 63, 3, s.channel.ChannelID()); e != nil {
					return e
				}
				continue
			}
			limit := authorityV3Stream64Slots
			if !wide && i != target {
				limit--
			}
			seen := map[quic.StreamID]bool{s.stream.StreamID(): true}
			for slot := 1; slot < limit; slot++ {
				app, e := stream64Open(ctx, s.channel, uint64(slot), scope.service, requestID(i, slot))
				if e != nil {
					return fmt.Errorf("64 owner %d slot %d: %w", i, slot, e)
				}
				if seen[app.raw.StreamID()] {
					return errLiveLab
				}
				seen[app.raw.StreamID()] = true
				extra[i] = append(extra[i], app)
				defer app.body.Close()
				initialHits++
			}
			// For the full tunnel the 65th stream must read an explicit denial,
			// not merely time out in the QUIC or active-worker semaphore.
			if e = stream64Denied(ctx, s.channel, 1, 1, s.channel.ChannelID()); e != nil {
				return e
			}
			wrong := s.channel.ChannelID()
			wrong[0] ^= 1
			if e = stream64Denied(ctx, s.channel, 63, 1, wrong); e != nil {
				return e
			}
			if e = stream64Denied(ctx, s.channel, 63, 2, s.channel.ChannelID()); e != nil {
				return e
			}
		}

		if hits.Load() != initialHits {
			return fmt.Errorf("initial origin correlation: %w", errLiveLab)
		}
	}

	var widePulses chan error
	if wide {
		widePulses = make(chan error, 1)
		go func() {
			for k, pulse := range pulses {
				tick := time.NewTimer(8 * time.Second)
				select {
				case <-ctx.Done():
					tick.Stop()
					widePulses <- ctx.Err()
					return
				case <-tick.C:
				}
				close(pulse)
				for i, stream := range streams {
					var marker [1]byte
					_, err := io.ReadFull(stream.body, marker[:])
					if err != nil || marker[0] != 'R' {
						widePulses <- fmt.Errorf("wide pulse %d owner %d: %w", k, i, errors.Join(errLiveLab, err))
						return
					}
					for _, a := range extra[i] {
						if _, err = io.ReadFull(a.body, marker[:]); err != nil || marker[0] != 'R' {
							widePulses <- fmt.Errorf("extra pulse %d owner %d: %w", k, i, errors.Join(errLiveLab, err))
							return
						}
					}
				}
			}
			widePulses <- nil
		}()
	}
	gate.mu.Lock()
	cached := gate.authorityV3Live
	gate.mu.Unlock()
	st, e := store.read(p, cached.Pin)
	initialRevision := uint64(1 + n)
	if commissioned {
		initialRevision += uint64(n)
	}
	if e != nil || st.Revision != initialRevision {
		return fmt.Errorf("bound checkpoint: %w", errLiveLab)
	}
	pin = cached.Pin
	var predecessor int64
	successors := make([][]byte, n)
	var pendingApplied RoadmapAuthorityV3Applied
	var pendingTerminal RoadmapAuthorityV3Terminal
	var pendingTerminalPin [32]byte
	targetWithdrawn := false
	withdrawPending := func(c context.Context, a RoadmapAuthorityV3Applied) error {
		d := a.Body.Decision
		if d.Owner != ids[target] || h.BeforePending(c, d.Owner, d.Request.Previous, d.Successor) != nil {
			return fmt.Errorf("source pending withdrawal: %w", errLiveLab)
		}
		pending, e := store.read(p, a.Body.Checkpoint)
		if e != nil {
			return e
		}
		t, e := signAuthorityV3Terminal(p, a.Body.Checkpoint, pending.rows()[authorityV3Index(p, d.Owner)], pending.Revision+1, operator)
		if e != nil {
			return e
		}
		if e = revokeGateway(t); e != nil {
			return e
		}
		gate.mu.Lock()
		pendingTerminalPin = gate.authorityV3Live.Pin
		gate.mu.Unlock()
		pendingTerminal = t
		if VerifyRoadmapAuthorityV3PendingTerminal(store.Dir, p, pendingTerminalPin, t, a) != nil {
			return errLiveLab
		}
		return nil
	}
	terminalSlot := uint64(2)
	if scale {
		terminalSlot = 3
	}
	verifyTarget := func(target int, digest [32]byte) error {
		var marker [1]byte
		n, e := streams[target].body.Read(marker[:])
		var reset *quic.StreamError
		if n != 0 || !errors.As(e, &reset) || !reset.Remote {
			return fmt.Errorf("missing explicit target reset: %w", errLiveLab)
		}
		for _, app := range extra[target] {
			n, e := app.body.Read(marker[:])
			var reset *quic.StreamError
			if n != 0 || !errors.As(e, &reset) || !reset.Remote {
				return fmt.Errorf("missing explicit target extra reset: %w", errors.Join(errLiveLab, e))
			}
		}
		probe, cancel := context.WithTimeout(ctx, time.Second)
		raw, credit, e := compactV3ProbeCredit(probe, streams[target].channel, terminalSlot)
		if raw != nil {
			_ = raw.Close()
		}
		cancel()
		if e != nil || credit != 1 {
			return fmt.Errorf("target new credit: %w", errLiveLab)
		}
		if h.Refill && !endurance {
			if e := stream64Denied(ctx, streams[target].channel, 63, 2, streams[target].channel.ChannelID()); e != nil {
				return e
			}
			c, cancel := context.WithTimeout(ctx, time.Second)
			e := streams[target].channel.RefillStreamCredits(c, 3)
			cancel()
			var remote *quic.ApplicationError
			if !errors.As(e, &remote) || !remote.Remote || remote.ErrorCode != 1 || remote.ErrorMessage != "lab credit refill denied" {
				return fmt.Errorf("missing explicit revoked refill terminal: %w", errors.Join(errLiveLab, e))
			}
		}
		ctarget := clients[target]
		ctarget.client.Transport.wire = successors[target]
		ctarget.client.Transport.policy.digest = digest
		if !sharedACPDenied(ctx, ctarget) {
			return fmt.Errorf("fresh successor not explicitly denied: %w", errLiveLab)
		}
		return nil
	}
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	if h.Failure != 0 {
		order = []int{1 - target, target}
	}
	startElapsed := time.Now()
	pulseIndex := 0
	nextPulse := startElapsed.Add(8 * time.Second)
	pulseUntil := func(until time.Time) error {
		for time.Now().Before(until) {
			at := nextPulse
			if until.Before(at) {
				at = until
			}
			timer := time.NewTimer(max(0, time.Until(at)))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			if at.Equal(until) {
				break
			}
			if pulseIndex >= len(pulses) {
				return errLiveLab
			}
			close(pulses[pulseIndex])
			pulseIndex++
			for i, stream := range streams {
				if targetWithdrawn && i == target {
					continue
				}
				var marker [1]byte
				if _, e := io.ReadFull(stream.body, marker[:]); e != nil || marker[0] != 'R' {
					return fmt.Errorf("elapsed pulse %d owner %d: %w", pulseIndex, i, errors.Join(errLiveLab, e))
				}
			}
			nextPulse = nextPulse.Add(8 * time.Second)
		}
		return nil
	}
	for round := uint64(0); round < rounds; round++ {
		if endurance {
			siblingRow := st.rows()[authorityV3Index(p, ids[1-target])]
			if siblingRow.Deadline == siblingRow.HardDeadline && targetWithdrawn {
				if e = pulseUntil(time.Unix(siblingRow.HardDeadline, 0)); e != nil {
					return e
				}
				// No successful EOF, timeout, or transport close may pass as expiry.
				sibling := streams[1-target]
				var marker [1]byte
				n, e := sibling.body.Read(marker[:])
				var reset *quic.StreamError
				if n != 0 || !errors.As(e, &reset) || !reset.Remote || time.Now().Unix() < siblingRow.HardDeadline {
					return fmt.Errorf("elapsed expiry reset: %w", errors.Join(errLiveLab, e))
				}
				client := clients[1-target]
				client.client.Transport.wire = successors[1-target]
				client.client.Transport.policy.digest = siblingRow.Current
				if !sharedACPDenied(ctx, client) || gate.authorityV3FreshUse(siblingRow.Current) {
					return fmt.Errorf("elapsed fresh TLS denial: %w", errLiveLab)
				}
				if e = h.Expired(ctx, siblingRow.Owner, siblingRow.Current, uint64(siblingRow.HardDeadline)); e != nil {
					return e
				}
				originMu.Lock()
				defer originMu.Unlock()
				if hits.Load() != 2 || len(originSeen) != 2 || originSeen[requestID(0, 0)] != 1 || originSeen[requestID(1, 0)] != 1 {
					return fmt.Errorf("elapsed origin correlation: %w", errLiveLab)
				}
				fmt.Printf("ENDURANCE_EXPIRED elapsed=%s pulses=%d sibling_generation=%d revision=%d hard_cutoff=%d\n", time.Since(startElapsed), pulseIndex, siblingRow.Generation, st.Revision, siblingRow.HardDeadline)
				return nil
			}
			renewAt := siblingRow.Deadline - int64(margin)
			if !targetWithdrawn {
				renewAt = min(renewAt, st.rows()[authorityV3Index(p, ids[target])].Deadline-int64(margin))
			}
			if e = pulseUntil(time.Unix(renewAt, 0)); e != nil {
				return e
			}
		}
		for _, i := range order {
			if endurance && targetWithdrawn && i == target {
				continue
			}
			client := clients[i]
			row := st.rows()[authorityV3Index(p, ids[i])]
			// Both sides independently derive the actual session exporter.
			sid, cid := streams[i].peer.config.SessionID, streams[i].channel.ChannelID()
			material, e := streams[i].peer.client.ExportKeyingMaterial(renewalLabBindingContext(p.Installation, sid, cid, artifacts[i].Binding.Digest))
			if e != nil || row.Session != sid || row.Channel != cid || row.Binding != sha256.Sum256(material) {
				return fmt.Errorf("bound exporter: %w", errLiveLab)
			}
			clear(material)
			if round == 0 {
				predecessor = max(predecessor, row.Deadline)
			}
			expires := uint64(time.Now().Unix() + 25)
			seconds := uint64(26)
			if wide || h.Stream64 {
				expires = uint64(time.Now().Unix() + 100)
				seconds = 101
			}
			if scale {
				now := time.Now().Unix()
				expires = uint64(max(row.Deadline+1, now+15))
				seconds = expires - uint64(now) + 1
				if int64(expires) > row.HardDeadline || seconds > uint64(splitMultiMaxGrantTTL/time.Second) {
					return fmt.Errorf("scale deadline would exceed bound: %w", errLiveLab)
				}
			}
			if endurance {
				now := uint64(time.Now().Unix())
				expires = min(uint64(row.HardDeadline), now+ttl)
				seconds = ttl
				if expires <= uint64(row.Deadline) || now >= uint64(row.Deadline) || row.Generation >= 256 {
					return fmt.Errorf("elapsed renewal bound: %w", errLiveLab)
				}
			}
			wire, e := h.Issue(ctx, row.Owner, row.Current, row.Generation, expires)
			if e != nil {
				return fmt.Errorf("actual ACP Renew: %w", e)
			}
			successors[i] = wire
			req := renewalLabRequest{Installation: p.Installation, Device: row.Device, Proof: row.Proof, Binding: row.Binding, Service: p.Service, Session: row.Session, Channel: row.Channel, Previous: row.Current, Request: randomFixtureID(), Generation: row.Generation, Seconds: seconds}
			signed, e := signRenewalLabRequest(req, client.proof)
			if e != nil {
				return e
			}
			// Invalid control attempts cannot invoke the source callback or consume a valid lease.
			if round == 0 {
				bad := signed
				bad.Signature[0] ^= 1
				wrongPeer := row.Device
				wrongPeer[0] ^= 1
				var badCalls int
				rejectSource := func(context.Context, string, RoadmapAuthorityV3Profile, [32]byte, RoadmapAuthorityV3Applied, RoadmapAuthorityV3Decision) (RoadmapAuthorityV3Outcome, RoadmapACPRetentionFloorV2, error) {
					badCalls++
					return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
				}
				if _, e = renewGateway(ctx, row.Device, bad, wire, rejectSource); e == nil {
					return errLiveLab
				}
				if _, e = renewGateway(ctx, wrongPeer, signed, wire, rejectSource); e == nil {
					return errLiveLab
				}
				if _, e = renewGateway(ctx, row.Device, signed, artifacts[(i+1)%n].Grant, rejectSource); e == nil {
					return errLiveLab
				}
				if badCalls != 0 || !gate.authorityV3FreshUse(artifacts[i].Binding.Digest) {
					return errLiveLab
				}
			}
			outcome, e := renewGateway(ctx, row.Device, signed, wire, func(c context.Context, dir string, profile RoadmapAuthorityV3Profile, expectedPin [32]byte, applied RoadmapAuthorityV3Applied, expected RoadmapAuthorityV3Decision) (RoadmapAuthorityV3Outcome, RoadmapACPRetentionFloorV2, error) {
				if gate.authorityV3FreshUse(artifacts[i].Binding.Digest) || hits.Load() != initialHits {
					return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
				}
				if round == 0 || (scale && round == rounds-1) {
					slot := uint64(1)
					if h.Stream64 && !wide && i != target {
						slot = 63
					}
					if round > 0 {
						slot = 2
					}
					probe, cancel := context.WithTimeout(c, time.Second)
					defer cancel()
					raw, credit, e := compactV3ProbeCredit(probe, streams[i].channel, slot)
					if raw != nil {
						_ = raw.Close()
					}
					if e != nil || credit != 1 || hits.Load() != initialHits {
						return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, fmt.Errorf("pending explicit fresh denial: %w", errLiveLab)
					}
				}
				if h.Failure != 0 && i == target {
					pendingApplied = applied
					outcome, f, e := h.Confirm(c, dir, profile, expectedPin, applied, expected)
					if h.Failure == 1 {
						if e == nil {
							return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
						}
						return outcome, f, e
					}
					if e != nil || outcome.Body.Applied != applied || !verifyAuthorityV3Outcome(p, outcome, f) {
						return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, errLiveLab
					}
					if e = withdrawPending(c, applied); e != nil {
						return RoadmapAuthorityV3Outcome{}, RoadmapACPRetentionFloorV2{}, e
					}
					return outcome, f, nil
				}
				return h.Confirm(c, dir, profile, expectedPin, applied, expected)
			})
			if h.Failure != 0 && i == target {
				if e == nil || pendingApplied.Body.Decision.Owner != row.Owner {
					return fmt.Errorf("target missing/late ACK activated: %w", errLiveLab)
				}
				if h.Failure == 1 {
					if e = withdrawPending(ctx, pendingApplied); e != nil {
						return e
					}
				}
				if pendingTerminalPin == ([32]byte{}) || pendingTerminal.Body.Owner != row.Owner || pendingTerminal.Body.Pending != sha256.Sum256(wire) {
					return errLiveLab
				}
				if e = verifyTarget(target, sha256.Sum256(wire)); e != nil {
					return e
				}
				gate.mu.Lock()
				cached = gate.authorityV3Live
				gate.mu.Unlock()
				pin, st = cached.Pin, cached.State
				targetWithdrawn = true
				continue
			}
			if e != nil || outcome.Body.Applied.Body.Decision.Successor != sha256.Sum256(wire) {
				return fmt.Errorf("source-confirmed independent renewal owner %d, remaining predecessor seconds %d: %w", i, row.Deadline-time.Now().Unix(), errors.Join(errLiveLab, e))
			}
			gate.mu.Lock()
			cached = gate.authorityV3Live
			gate.mu.Unlock()
			pin, st = cached.Pin, cached.State
			next := st.rows()[authorityV3Index(p, ids[i])]
			if next.Generation != round+2 || next.Current != sha256.Sum256(wire) || next.Deadline != int64(expires) {
				return fmt.Errorf("committed successor: %w", errLiveLab)
			}
		}
		if endurance {
			if round == 0 {
				row := st.rows()[authorityV3Index(p, ids[target])]
				if e = before(ctx, row.Owner, row.Current); e != nil {
					return e
				}
				terminal, e := signAuthorityV3Terminal(p, pin, row, st.Revision+1, operator)
				if e != nil {
					return e
				}
				if e = revokeGateway(terminal); e != nil {
					return e
				}
				if e = verifyTarget(target, row.Current); e != nil {
					return e
				}
				gate.mu.Lock()
				cached = gate.authorityV3Live
				gate.mu.Unlock()
				if e = h.Terminal(ctx, store.Dir, p, cached.Pin, terminal, row.Owner, row.Current); e != nil {
					return e
				}
				pin, st = cached.Pin, cached.State
				targetWithdrawn = true
			}
			fmt.Printf("ENDURANCE_RENEWAL round=%d elapsed=%s revision=%d pulses=%d target_revoked=%t\n", round+1, time.Since(startElapsed), st.Revision, pulseIndex, targetWithdrawn)
		}
		if scale {
			close(pulses[round])
			for _, stream := range streams {
				var marker [1]byte
				if _, e = io.ReadFull(stream.body, marker[:]); e != nil || marker[0] != 'R' {
					return fmt.Errorf("ordered live marker round %d: %w", round+1, errLiveLab)
				}
			}
		}
	}
	if endurance {
		return fmt.Errorf("elapsed renewal budget exhausted: %w", errLiveLab)
	}
	if st.Revision != initialRevision+2*uint64(n)*rounds || (h.Failure != 0 && !targetWithdrawn) || len(st.Replay) != (n+int(uint64(n)*rounds))*authorityV3ReplayWidth || hits.Load() != initialHits {
		return fmt.Errorf("unexpected authority revision: %w", errLiveLab)
	}
	if wide {
		select {
		case e = <-widePulses:
			if e != nil {
				return e
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	timer := time.NewTimer(max(0, time.Until(time.Unix(predecessor+1, 0))))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	close(middle)
	for i, s := range streams {
		if targetWithdrawn && i == target {
			continue
		}
		var marker [1]byte
		if _, e = io.ReadFull(s.body, marker[:]); e != nil || marker[0] != 'M' {
			return fmt.Errorf("no original continuity after old deadline owner %d: %w", i, errors.Join(errLiveLab, e))
		}
		for _, a := range extra[i] {
			if _, e = io.ReadFull(a.body, marker[:]); e != nil || marker[0] != 'M' {
				return fmt.Errorf("no extra original continuity: %w", errors.Join(errLiveLab, e))
			}
		}
	}
	revokedSet := map[int]bool{target: true}
	if wide {
		revokedSet[(target+10)%n] = true
		revokedSet[(target+20)%n] = true
	}
	if !targetWithdrawn {
		targets := []int{target}
		if wide {
			targets = append(targets, (target+10)%n, (target+20)%n)
		}
		for _, target := range targets {
			revoked := st.rows()[authorityV3Index(p, ids[target])]
			if e = before(ctx, revoked.Owner, revoked.Current); e != nil {
				return fmt.Errorf("source withdrawal intent: %w", e)
			}
			terminal, e := signAuthorityV3Terminal(p, pin, revoked, st.Revision+1, operator)
			if e != nil {
				return e
			}
			if e = revokeGateway(terminal); e != nil {
				return e
			}
			if e = verifyTarget(target, revoked.Current); e != nil {
				return e
			}
			gate.mu.Lock()
			cached = gate.authorityV3Live
			gate.mu.Unlock()
			if cached.State.Revision != st.Revision+1 || gate.floor != "" || gate.cold != nil || gate.renewal != nil {
				return errLiveLab
			}
			if e = h.Terminal(ctx, store.Dir, p, cached.Pin, terminal, revoked.Owner, revoked.Current); e != nil {
				return fmt.Errorf("source terminal confirmation: %w", e)
			}
			pin, st = cached.Pin, cached.State
		}
	}
	close(release)
	for i, sibling := range streams {
		if revokedSet[i] {
			continue
		}

		rest, e := io.ReadAll(sibling.body)
		if e != nil || string(rest) != "Q" || hits.Load() != initialHits {
			return fmt.Errorf("sibling original continuity: %w", errLiveLab)
		}
		for _, a := range extra[i] {
			got, e := io.ReadAll(a.body)
			if e != nil || string(got) != "Q" {
				return fmt.Errorf("sibling original extra continuity: %w", errors.Join(errLiveLab, e))
			}
		}
	}
	expectedHits := initialHits
	for i, sibling := range streams {
		if revokedSet[i] {
			continue
		}
		if h.Stream64 {
			if wide {
				continue
			}
			var a stream64LabApplication
			var e error
			if h.Refill {
				if e = sibling.channel.RefillStreamCredits(ctx, 3); e != nil {
					return fmt.Errorf("epoch3 sibling fresh refill: %w", e)
				}
				for _, epoch := range []uint64{1, 2} {
					if e = stream64Denied(ctx, sibling.channel, 63, epoch, sibling.channel.ChannelID()); e != nil {
						return e
					}
				}
				a, e = stream64OpenEpoch(ctx, sibling.channel, 3, 0, scope.service, requestID(i, 128))
			} else {
				a, e = stream64Open(ctx, sibling.channel, 63, scope.service, requestID(i, 63))
			}

			if e != nil {
				return fmt.Errorf("sibling new stream64: %w", e)
			}
			defer a.body.Close()
			rest, e := io.ReadAll(a.body)
			if e != nil || string(rest) != strings.Repeat("R", len(pulses))+"MQ" || hits.Load() != expectedHits+1 {
				return fmt.Errorf("sibling new origin: %w", errors.Join(errLiveLab, e))
			}
			expectedHits++
			continue
		}
		probe, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		raw, credit, e := compactV3ProbeCredit(probe, sibling.channel, terminalSlot)
		if e != nil || credit != 0 || raw.StreamID() == sibling.stream.StreamID() {
			return fmt.Errorf("sibling new same peer: %w", errLiveLab)
		}
		if _, e = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %032x\r\n\r\n", scope.service, 100+i); e != nil {
			return e
		}
		if e = raw.Close(); e != nil {
			return e
		}
		response, e := http.ReadResponse(bufio.NewReader(raw), nil)
		if e != nil {
			return e
		}
		got, e := io.ReadAll(response.Body)
		_ = response.Body.Close()
		want := append([]byte("P"), bytes.Repeat([]byte("R"), len(pulses))...)
		want = append(want, []byte("MQ")...)
		if e != nil || response.StatusCode != http.StatusOK || !bytes.Equal(got, want) || hits.Load() != expectedHits+1 {
			return fmt.Errorf("sibling new origin: %w", errLiveLab)
		}

		expectedHits++
	}
	if h.Stream64 {
		if hits.Load() != int32(len(allowedIDs)) {
			return fmt.Errorf("final origin count: %w", errLiveLab)
		}
		originMu.Lock()
		defer originMu.Unlock()
		if len(originSeen) != len(allowedIDs) {
			return errLiveLab
		}
		for id := range allowedIDs {
			if originSeen[id] != 1 {
				return errLiveLab
			}
		}
	} else if hits.Load() != int32(2*n-len(revokedSet)) {
		return errLiveLab
	}
	if targetWithdrawn {
		if e = h.PendingTerminal(ctx, store.Dir, p, pendingTerminalPin, pendingApplied, pendingTerminal); e != nil {
			return fmt.Errorf("source pending reconciliation: %w", e)
		}
	}
	return nil
}
