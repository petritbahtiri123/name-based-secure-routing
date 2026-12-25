//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"crypto/sha256"
)

// Explicit lab-only mandatory second authority. Legacy signed policy still
// constrains bootstrap and cold recovery; renewal of a live lease additionally
// requires the exact independently confirmed compact lineage. No disk/provider
// calls here. Caller holds the existing gate lock.
type compactV3AdmissionRow struct {
	Owner, Device, Proof, Digest [32]byte
	Generation, GatewayRevision  uint64
	Deadline                     int64
	Terminal                     bool
}
type compactV3AdmissionGate struct {
	profile            compactRetentionProfileV3
	rows               [4]compactV3AdmissionRow
	confirmedRevision  uint64
	confirmedPin       [32]byte
	accepted, rejected uint64
}
type compactV3AdmissionCandidate struct {
	Profile  [32]byte
	Pin      [32]byte
	State    compactV3Reservations
	Evidence compactV3VerifiedEvidence
}

func (c *compactV3AdmissionGate) index(owner [32]byte) int {
	if c == nil || c.profile.OwnerCount > uint8(len(c.rows)) {
		return -1
	}
	for i := 0; i < int(c.profile.OwnerCount); i++ {
		if c.profile.Owners[i] == owner && owner != ([32]byte{}) {
			return i
		}
	}
	return -1
}
func (c *compactV3AdmissionGate) commission(b liveBinding, revision uint64) bool {
	if b.ACPOwner == nil || b.Digest == ([32]byte{}) || b.Proof == ([32]byte{}) || len(b.Leaf) == 0 || b.Expires <= 0 || revision == 0 {
		return false
	}
	i := c.index(*b.ACPOwner)
	if i < 0 || c.rows[i] != (compactV3AdmissionRow{}) {
		return false
	}
	c.rows[i] = compactV3AdmissionRow{Owner: *b.ACPOwner, Device: sha256.Sum256(b.Leaf), Proof: b.Proof, Digest: b.Digest, Generation: 1, GatewayRevision: revision, Deadline: b.Expires}
	return true
}
func (c *compactV3AdmissionGate) remove(owner [32]byte) {
	i := c.index(owner)
	if i >= 0 && c.rows[i].Owner == owner {
		c.rows[i].Terminal = true
	}
}
func (c *compactV3AdmissionGate) permits(b liveBinding) bool {
	if b.ACPOwner == nil {
		return false
	}
	i := c.index(*b.ACPOwner)
	if i < 0 {
		return false
	}
	r := c.rows[i]
	return !r.Terminal && r.Owner == *b.ACPOwner && r.Device == sha256.Sum256(b.Leaf) && r.Proof == b.Proof && r.Digest == b.Digest && r.Deadline == b.Expires
}
func (g *liveLabGate) compactPermitsV3Locked(b liveBinding) bool {
	return g.compactAdmissionV3 == nil || g.compactAdmissionV3.permits(b)
}
func (c *compactV3AdmissionGate) predecessor(d acpSuccessorDecision, l *renewalLabLease) bool {
	i := c.index(d.Owner)
	if i < 0 || l == nil {
		return false
	}
	r := c.rows[i]
	return !r.Terminal && r.Owner == d.Owner && r.Device == d.Request.Device && r.Proof == d.Request.Proof && r.Digest == d.Request.Previous && r.Generation == d.Request.Generation &&
		l.current == r.Digest && l.device == r.Device && l.proof == r.Proof && l.generation == r.Generation && l.deadline == r.Deadline && l.session == d.Request.Session && l.channel == d.Request.Channel && l.binding == d.Request.Binding
}
func (c *compactV3AdmissionGate) provisional(d acpSuccessorDecision, b liveBinding) bool {
	i := c.index(d.Owner)
	if i < 0 || b.ACPOwner == nil {
		return false
	}
	r := c.rows[i]
	return !r.Terminal && r.Owner == d.Owner && r.Device == d.Request.Device && r.Proof == d.Request.Proof && r.Digest == d.Request.Previous && r.Generation == d.Request.Generation &&
		d.Generation == r.Generation+1 && d.Revision > r.GatewayRevision && *b.ACPOwner == d.Owner && sha256.Sum256(b.Leaf) == r.Device && b.Proof == r.Proof && b.Digest == d.Successor && b.Expires == d.Deadline
}
func (g *liveLabGate) compactApplyV3Locked(next map[[32]byte]liveBinding, candidate *acpSuccessorDecision) bool {
	c := g.compactAdmissionV3
	if c == nil {
		return true
	}
	for _, b := range next {
		if c.permits(b) {
			continue
		}
		if b.ACPOwner == nil {
			return false
		}
		d, ok := g.acpAdmissionV2[*b.ACPOwner]
		if candidate != nil && candidate.Owner == *b.ACPOwner {
			d = *candidate
			ok = true
		}
		if !ok || !c.provisional(d, b) {
			return false
		}
	}
	return true
}
func (g *liveLabGate) compactCandidateV3Locked(p *acpPendingV2Confirmation, ack RoadmapACPCommitOutcome) bool {
	c := g.compactAdmissionV3
	if c == nil {
		return true
	}
	d, ok := acpSuccessorDecisionFor(p.proof.Body)
	v := p.compactV3
	if !ok || v == nil || !c.predecessor(d, p.lease) || !c.provisional(d, p.next.binding) {
		return false
	}
	profile, e := compactV3ProfileID(c.profile)
	st, ev := v.State, v.Evidence
	if e != nil || v.Profile != profile || v.Pin == ([32]byte{}) || v.Pin == c.confirmedPin || st.Revision <= c.confirmedRevision || st.Profile != profile || !validCompactV3Reservations(c.profile, st) ||
		ev.Profile != profile || ev.Owner != d.Owner || ev.Prior != d.Request.Previous || ev.Successor != d.Successor || ev.Device != d.Request.Device || ev.ClientProof != d.Request.Proof || ev.Binding != d.Request.Binding || ev.Session != d.Request.Session || ev.Channel != d.Request.Channel || ev.Request != d.Request.Request ||
		ev.Generation != d.Generation || ev.GatewayRevision != d.Revision || ev.SourceRevision != ack.SourceRevision || ev.Deadline != uint64(d.Deadline) || ev.PriorDeadline != uint64(p.deadline) || st.SourceFloor != ev.SourceRevision || st.GatewayFloor != ev.GatewayRevision || st.ClockFloor != ev.Clock {
		return false
	}
	row := st.Owners[c.index(d.Owner)]
	return row.Owner == d.Owner && row.Pending == (compactV3Slot{}) && row.Terminal == (compactV3Slot{}) && row.Latest.Reference == ev.AcceptedRef && row.Latest.Revision == st.Revision && row.LatestMeta == compactV3Meta(ev) && row.Lineage == compactV3LineageFor(ev)
}
func (g *liveLabGate) compactActivateV3Locked(p *acpPendingV2Confirmation) {
	c := g.compactAdmissionV3
	if c == nil {
		return
	}
	d, _ := acpSuccessorDecisionFor(p.proof.Body)
	i := c.index(d.Owner)
	c.rows[i] = compactV3AdmissionRow{Owner: d.Owner, Device: d.Request.Device, Proof: d.Request.Proof, Digest: d.Successor, Generation: d.Generation, GatewayRevision: d.Revision, Deadline: d.Deadline}
	c.confirmedRevision = p.compactV3.State.Revision
	c.confirmedPin = p.compactV3.Pin
	c.accepted++
}
