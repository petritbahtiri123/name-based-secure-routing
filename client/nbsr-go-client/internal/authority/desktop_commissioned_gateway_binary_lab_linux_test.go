//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestCommissionedGatewayBinaryBootstrap(t *testing.T) {
	p := wirepeer.RoadmapAuthorityV3Profile{Version: wirepeer.RoadmapAuthorityV3CommissionedProfileName, OwnerCount: 1, Gateway: [32]byte{1}, SourceOperator: "source.operator", SourceProfile: "lab-profile", Service: "service.internal", Installation: [16]byte{1}, Scope: [32]byte{11}, GatewayScope: [32]byte{12}, Policy: [32]byte{13}, Operator: [32]byte{4}, Issuer: [32]byte{5}, Source: [32]byte{6}, Anchor: [32]byte{7}, Clock: [32]byte{8}}
	p.WideOwners[0] = [32]byte{3}
	c := commissionedGatewayBootstrap{Profile: p, Route: wirepeer.RoadmapCommissionedRouteScope{SourceOperator: p.SourceOperator, SourceEdge: "edge-a", DestinationOperator: "target.operator", DestinationEdge: "edge-b", Service: p.Service, IssuerKID: "nbsr-roadmap-test-route", Port: 443}, Listen: netip.MustParseAddrPort("127.0.0.1:0"), Origin: netip.MustParseAddrPort("127.0.0.1:1234"), Pins: commissionedGatewayPins{Receipt: p.Gateway, TLS: [32]byte{2}}, TraceIDs: []string{"00000000000000000000000000000001"}}
	parse := func(v commissionedGatewayBootstrap) error {
		raw, e := json.Marshal(v)
		if e != nil {
			return e
		}
		_, e = readCommissionedGatewayBootstrap(bufio.NewReaderSize(bytes.NewReader(append(raw, '\n')), commissionedSourceBootstrapMax))
		return e
	}
	if e := parse(c); e != nil {
		t.Fatal("valid public bootstrap", e)
	}
	for name, mutate := range map[string]func(*commissionedGatewayBootstrap){
		"legacy":          func(c *commissionedGatewayBootstrap) { c.Profile.Version = "legacy" },
		"pin":             func(c *commissionedGatewayBootstrap) { c.Pins.Receipt[1] ^= 1 },
		"same key":        func(c *commissionedGatewayBootstrap) { c.Pins.TLS = c.Pins.Receipt },
		"non-loopback":    func(c *commissionedGatewayBootstrap) { c.Listen = netip.MustParseAddrPort("0.0.0.0:0") },
		"external origin": func(c *commissionedGatewayBootstrap) { c.Origin = netip.MustParseAddrPort("192.0.2.1:4433") },
		"wrong service":   func(c *commissionedGatewayBootstrap) { c.Route.Service = "wrong" },
		"duplicate trace": func(c *commissionedGatewayBootstrap) { c.TraceIDs = append(c.TraceIDs, c.TraceIDs[0]) },
		"bad trace":       func(c *commissionedGatewayBootstrap) { c.TraceIDs = []string{"secret"} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := c
			mutate(&bad)
			if parse(bad) == nil {
				t.Fatal("invalid bootstrap accepted")
			}
		})
	}
	raw, _ := json.Marshal(c)
	if _, e := readCommissionedGatewayBootstrap(bufio.NewReaderSize(bytes.NewReader(append([]byte(" "), append(raw, '\n')...)), commissionedSourceBootstrapMax)); e == nil {
		t.Fatal("noncanonical accepted")
	}
}
