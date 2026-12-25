//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import "nbsr.local/interop/nbsr-go-peer/wirepeer"

// The acceptance driver uses the same non-test pinned pair supervisor that owns
// the actual processes, without duplicating their launch or control lifecycle.
func commissionedPairProcessHooks(p commissionedPairController) wirepeer.RoadmapCommissionedGatewayProcessHooks {
	return wirepeer.RoadmapCommissionedGatewayProcessHooks{
		Launch: p.LaunchGateway,
		Head: func(owner [32]byte) ([32]byte, uint64, wirepeer.RoadmapAuthorityV3Row, error) {
			r, e := p.Gateway(commissionedGatewaySupervisorCommand{Op: "head", Owner: owner}, "head")
			if e != nil || r.Row == nil || r.Row.Owner != owner || r.Revision == 0 {
				return [32]byte{}, 0, wirepeer.RoadmapAuthorityV3Row{}, ErrBindingMismatch
			}
			return r.Pin, r.Revision, *r.Row, nil
		},
		First: func(owner, proof [32]byte, leaf, wire []byte) error {
			_, e := p.Gateway(commissionedGatewaySupervisorCommand{Op: "first", Owner: owner, Proof: proof, Leaf: leaf, Wire: wire}, "first")
			return e
		},
		Renew: func(peer [32]byte, s wirepeer.RoadmapCommissionedSignedRenewal, wire []byte) (wirepeer.RoadmapAuthorityV3Outcome, error) {
			r, e := p.Gateway(commissionedGatewaySupervisorCommand{Op: "renew", Peer: peer, Signed: &s, Wire: wire}, "renewed")
			if e != nil || r.Outcome == nil {
				return wirepeer.RoadmapAuthorityV3Outcome{}, ErrBindingMismatch
			}
			return *r.Outcome, nil
		},
		Terminal: func(term wirepeer.RoadmapAuthorityV3Terminal) error {
			_, e := p.Gateway(commissionedGatewaySupervisorCommand{Op: "terminal", Terminal: &term}, "terminal")
			return e
		},
	}
}
