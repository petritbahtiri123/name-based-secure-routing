//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"time"
)

// Opt-in only. The candidate is included in complete policy snapshots but
// fenced from admission until exact durable source acknowledgement.
type acpPendingV2Confirmation struct {
	proof             RoadmapACPCommitProof
	lease             *renewalLabLease
	next              *splitMultiAuthorization
	deadline          int64
	retention         *acpRetentionRecordV2
	retentionDeadline time.Time
	compactV3         *compactV3AdmissionCandidate
}

// Caller holds the authority mutation lock, then the gateway lock. The old
// authorized connection's permit may continue only until its old deadline.
func (g *liveLabGate) pendingACPLeaseV2Locked(p *acpPendingV2Confirmation) bool {
	d, ok := acpSuccessorDecisionFor(p.proof.Body)
	l := p.lease
	if !ok || l == nil || l.ctx.Err() != nil || l.current != d.Request.Previous || l.generation != d.Request.Generation || l.deadline != p.deadline ||
		time.Now().Unix() >= p.deadline || time.Now().Unix() >= l.hard || g.cold == nil || g.cold.invalid || !g.expiry.After(time.Now()) {
		return false
	}
	if g.compactAdmissionV3 != nil && !g.compactAdmissionV3.predecessor(d, l) {
		return false
	}
	fence, found := g.acpAdmissionV2[d.Owner]
	slot, present := g.acpWithdrawalV2[d.Owner]
	pin, pinned := g.pins[d.Request.Device]
	return found && fence == d && present && slot.Lease == l && pinned && pin.ACPOwner != nil && *pin.ACPOwner == d.Owner &&
		pin.Digest == d.Successor && pin.Proof == d.Request.Proof && pin.Expires == d.Deadline &&
		bytes.Equal(pin.Leaf, p.next.binding.Leaf) && g.retired[d.Request.Previous] && !g.retired[d.Successor]
}
func (g *liveLabGate) pendingACPLeaseV2(p *acpPendingV2Confirmation) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pendingACPLeaseV2Locked(p)
}
func (g *liveLabGate) hasACPAdmissionV2(owner [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.acpAdmissionV2[owner]
	return ok
}

// The persisted exact source outcome and latest durable gateway checkpoint
// must both be verified before the fence can be lifted.
func (g *liveLabGate) activateACPConfirmationV2(p *acpPendingV2Confirmation, a *acpRenewalLab, ack RoadmapACPCommitOutcome) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := acpSuccessorDecisionFor(p.proof.Body)
	if !ok || !g.pendingACPLeaseV2Locked(p) || !acpWithdrawalV2ProofMatches(g.acpWithdrawalV2[d.Owner].Proof, p.proof) ||
		!g.coldReceiptReadyLocked(&d) || !recoveryCommitFloor(RoadmapACPCommitRecoveryContext{Anchor: g.cold.pin, FloorDir: g.floor}) ||
		ack.SourceRevision <= a.lastSourceRevision || d.Revision <= a.lastGatewayCommitRevision {
		return errLiveLab
	}
	// The exact signed source outcome is durable ordering evidence, not
	// a permission. Even a V3 admission rejection must retain this barrier.
	if a.retentionV2 != nil {
		if p.retention == nil || p.retentionDeadline.IsZero() || !time.Now().Before(p.retentionDeadline) {
			return errLiveLab
		}
		clock, e := persistACPRetentionRecordV2(a.retentionDirV2, g.floor, *p.retention, ack, p.proof, [32]byte(a.pin), a.retentionV2.Config, a.lastRetentionClockV2)
		if e != nil {
			return e
		}
		a.lastRetentionClockV2 = clock
		if !time.Now().Before(p.retentionDeadline) || !g.pendingACPLeaseV2Locked(p) {
			return errLiveLab
		}
	}
	if e := persistACPCommitOutcome(a.commitDir, g.floor, ack, p.proof, [32]byte(a.pin), a.sourcePin); e != nil {
		return e
	}
	// A durable but undelivered outcome is still an ordering barrier.
	a.lastSourceRevision = ack.SourceRevision
	a.lastGatewayCommitRevision = d.Revision
	checked, e := readACPCommitOutcome(a.commitDir, g.floor, p.proof, [32]byte(a.pin), a.sourcePin)
	if e != nil || checked.Signature != ack.Signature || !g.pendingACPLeaseV2Locked(p) || (a.retentionV2 != nil && !time.Now().Before(p.retentionDeadline)) {
		return errLiveLab
	}
	if !g.compactCandidateV3Locked(p, ack) {
		g.compactAdmissionV3.rejected++
		return errLiveLab
	}
	g.compactActivateV3Locked(p)
	delete(g.acpAdmissionV2, d.Owner)
	delete(g.acpWithdrawalV2, d.Owner)
	return nil
}

func (a *splitMultiAuthority) confirmACPRenewalV2Locked(label string, l *renewalLabLease, old, next *splitMultiAuthorization, proof RoadmapACPCommitProof, requestDigest [32]byte, raw []byte) ([]byte, error) {
	r := a.acpRenewal
	d, ok := acpSuccessorDecisionFor(proof.Body)
	if !ok {
		return nil, errLiveLab
	}
	p := &acpPendingV2Confirmation{proof: proof, lease: l, next: next, deadline: l.deadline}
	// Cleanup only this owner; if a sibling revision already removed the
	// candidate the terminal journal is used without generating a new revision.
	withdraw := func() ([]byte, error) {
		if a.gate.hasACPAdmissionV2(d.Owner) {
			_ = a.applyLocked(time.Now(), label, nil)
		}
		a.stopRenewalLocked(label)
		delete(a.grants, label)
		delete(a.capabilities, label)
		a.registry.mu.Lock()
		if row := a.registry.rows[label]; row != nil {
			if row.state != "expired" {
				row.state = "revoked"
			}
			row.pair = nil
		}
		a.registry.mu.Unlock()
		_, _ = a.gate.storeACPWithdrawalV2(d.Owner, r.withdrawalV2Dir)
		return nil, errLiveLab
	}
	if r.pendingV2[label] != nil || len(r.pendingV2) >= a.registry.capacity || a.gate.captureACPWithdrawalV2(proof) != nil {
		return withdraw()
	}
	r.pendingV2[label] = p
	defer delete(r.pendingV2, label)
	clear(old.wire)
	a.grants[label] = next
	a.renewal.usedGrants[d.Successor] = true
	l.usedRequests[d.Request.Request] = true
	ctx, cancel := context.WithDeadline(l.ctx, time.Unix(p.deadline, 0))
	defer cancel()
	// Provider receives a private copy. The old generation is never extended
	// merely by a pending candidate or by an unverified late response.
	var ack RoadmapACPCommitOutcome
	var e error
	func() {
		a.mu.Unlock()
		defer a.mu.Lock()
		ack, e = r.confirmed(ctx, d.Owner, d.Request.Previous, d.Successor, d.Request.Generation, bytes.Clone(raw))
		if e == nil && r.retentionV2 != nil {
			record, deadline, qe := queryACPRetentionV2(ctx, r.retentionV2, ack, proof, [32]byte(r.pin), r.sourcePin)
			if qe != nil {
				e = qe
				return
			}
			p.retention = &record
			p.retentionDeadline = deadline
		}
	}()
	now := time.Now()
	if e != nil || ctx.Err() != nil || !a.renewalClockLocked(now) || r.pendingV2[label] != p ||
		a.renewal.leases[label] != l || a.grants[label] != next || !a.leaseLiveLocked(now, label, l) ||
		a.gate.activateACPConfirmationV2(p, r, ack) != nil {
		return withdraw()
	}
	l.current, l.deadline, l.generation = d.Successor, d.Deadline, d.Generation
	clear(l.lastReceipt)
	l.lastRequest, l.lastReceipt = requestDigest, bytes.Clone(raw)
	a.timerLocked(label, l)
	return raw, nil
}
