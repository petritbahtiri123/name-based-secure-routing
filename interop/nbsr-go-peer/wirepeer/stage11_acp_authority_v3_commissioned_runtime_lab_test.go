//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCommissionedGatewayRuntimeLaunch(t *testing.T) {
	for _, capacity := range []uint8{1, 32} {
		p, key, src, _, floor := commissionedSignedFixture(t, capacity)
		scope := RoadmapCommissionedRouteScope{SourceOperator: p.SourceOperator, SourceEdge: "client.edge", DestinationOperator: "destination.operator", DestinationEdge: "gateway.edge", Service: p.Service, IssuerKID: "test-route", Port: 443}
		p.GatewayScope = coldScopeDigest(scope.internal())
		roster, e := signAuthorityV3Commission(p, floor(1), src)
		if e != nil {
			t.Fatal(e)
		}
		server, e := fixtureLeafUntil(scope.DestinationEdge, x509.ExtKeyUsageServerAuth, 4*time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		dir := filepath.Join(ownedWirepeerTestDir(t), "authority-v3")
		if e = os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
		c := RoadmapCommissionedGatewayConfig{StateDirectory: dir, Profile: p, Commission: roster, Floor: floor(1), GatewayKey: key, Route: scope, Listen: netip.MustParseAddrPort("127.0.0.1:0"), Origin: netip.MustParseAddrPort("127.0.0.1:49152"), TLS: server, TLSCertificateSHA256: sha256.Sum256(server.Certificate[0])}
		for name, mutate := range map[string]func(*RoadmapCommissionedGatewayConfig){
			"external listen":        func(c *RoadmapCommissionedGatewayConfig) { c.Listen = netip.MustParseAddrPort("0.0.0.0:0") },
			"external origin":        func(c *RoadmapCommissionedGatewayConfig) { c.Origin = netip.MustParseAddrPort("192.0.2.1:49152") },
			"wrong route":            func(c *RoadmapCommissionedGatewayConfig) { c.Route.Service = "different.service" },
			"wrong TLS pin":          func(c *RoadmapCommissionedGatewayConfig) { c.TLSCertificateSHA256[0] ^= 1 },
			"wrong roster signature": func(c *RoadmapCommissionedGatewayConfig) { c.Commission.Signature[0] ^= 1 },
			"legacy profile":         func(c *RoadmapCommissionedGatewayConfig) { c.Profile.Version = authorityV3RefillProfileName },
		} {
			t.Run(name, func(t *testing.T) {
				bad := c
				mutate(&bad)
				g, e := StartRoadmapCommissionedGateway(t.Context(), bad)
				if e == nil || g != nil {
					t.Fatal("invalid launch accepted")
				}
				entries, e := os.ReadDir(dir)
				if e != nil || len(entries) != 0 {
					t.Fatal("invalid launch changed fresh state")
				}
			})
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		g, e := StartRoadmapCommissionedGateway(ctx, c)
		if e != nil {
			cancel()
			t.Fatal("signed fresh launch", e)
		}
		address, e := g.Endpoint()
		if e != nil || !address.Addr().IsLoopback() || address.Port() == 0 {
			t.Fatal("listener not bounded")
		}
		for i := 0; i < int(capacity); i++ {
			_, revision, row, e := g.Head(p.WideOwners[i])
			if e != nil || revision != 1 || !authorityV3Placeholder(p, row) {
				t.Fatal("owner-only startup")
			}
		}
		if _, _, _, e = g.Head([32]byte{0xff}); e == nil {
			t.Fatal("unknown owner")
		}
		client, e := makeLiveClientForScope(ownedWirepeerTestDir(t), "unauthorized", server, 4*time.Minute, scope.internal())
		if e != nil || !client.denied(ctx, address.String()) {
			t.Fatal("empty roster should deny TLS", e)
		}
		if e = g.ApplyFirst(RoadmapAuthorityV3FirstGrant{}, floor(1), nil, nil); e == nil {
			t.Fatal("empty grant accepted")
		}
		if e = g.ApplyTerminal(RoadmapAuthorityV3Terminal{}); e == nil {
			t.Fatal("unsigned terminal accepted")
		}
		if duplicate, e := StartRoadmapCommissionedGateway(ctx, c); e == nil || duplicate != nil {
			t.Fatal("fresh launch reopened existing state")
		}
		t.Run("concurrent close waits for cleanup", func(t *testing.T) {
			release, e := g.begin()
			if e != nil {
				t.Fatal(e)
			}
			first := make(chan error, 1)
			second := make(chan error, 1)
			go func() { first <- g.Close() }()
			<-g.ctx.Done()
			go func() { second <- g.Close() }()
			early := false
			var secondErr error
			select {
			case secondErr = <-second:
				early = true
			case <-time.After(50 * time.Millisecond):
			}
			release()
			firstErr := <-first
			if !early {
				secondErr = <-second
			}
			if early || firstErr != nil || secondErr != nil {
				t.Fatalf("close did not wait for cleanup: early=%v first=%v second=%v", early, firstErr, secondErr)
			}
		})
		cancel()
		if _, e = g.Endpoint(); e == nil {
			t.Fatal("closed gateway exposes endpoint")
		}
	}
}
