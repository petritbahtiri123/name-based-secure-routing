//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
)

// Separate, opt-in lab contract. This file allocates bounded evidence slots
// only. A reservation is never a route grant, authorization, or proof that an
// artifact is valid. Release/activation require a verified actual ACP
// lifecycle and are deliberately not exposed by the allocator.
const compactV3MaxRevision uint64 = 65536
const compactV3TerminalRevisionReserve uint64 = 32
const compactV3ReservationMaxBytes = 20480 // includes latest, two retired records, pending and terminal per owner
const compactV3ProfileName = "compact-retention-v3"

type compactRetentionProfileV3 struct {
	Version                                          string
	Installation                                     [16]byte
	Scope, GatewayScope, Policy                      [32]byte
	SourceOperator, SourceProfile, Service           string
	Operator, Gateway, Issuer, Source, Anchor, Clock [32]byte
	OwnerCount                                       uint8
	// Initial proof gate only supports 2–4 independently verified owners.
	// The 30/32-owner runtime needs a separate measured capacity validation.
	Owners [4][32]byte
	// Separate actual-authority wide profile, never used by compact sidecar.
	WideOwners [32][32]byte `json:"-"`
}

func compactV3ProfileFieldsOK(p compactRetentionProfileV3) bool {
	var zero [32]byte
	if p.Installation == ([16]byte{}) || p.Scope == zero || p.Policy == zero || p.GatewayScope == zero || !retentionV2Text(p.SourceOperator) || !retentionV2Text(p.SourceProfile) || !retentionV2Text(p.Service) {
		return false
	}
	seen := map[[32]byte]bool{}
	for _, pin := range [][32]byte{p.Operator, p.Gateway, p.Issuer, p.Source, p.Anchor, p.Clock} {
		if pin == zero || seen[pin] {
			return false
		}
		seen[pin] = true
	}
	return true
}
func compactV3ProfileID(p compactRetentionProfileV3) ([32]byte, error) {
	var zero [32]byte
	if p.WideOwners != ([32][32]byte{}) || p.Version != compactV3ProfileName || !compactV3ProfileFieldsOK(p) || p.OwnerCount < 2 || int(p.OwnerCount) > len(p.Owners) {
		return zero, errLiveLab
	}
	for i, id := range p.Owners {
		if i >= int(p.OwnerCount) {
			if id != zero {
				return zero, errLiveLab
			}
			continue
		}
		if id == zero || (i > 0 && bytes.Compare(p.Owners[i-1][:], id[:]) >= 0) {
			return zero, errLiveLab
		}
	}
	raw, e := json.Marshal(p)
	if e != nil || len(raw) > 4096 {
		return zero, errLiveLab
	}
	return sha256.Sum256(append([]byte("NBSR isolated compact retention profile v3\x00"), raw...)), nil
}

// Common pure checked increment reused by the existing mathematical model.
// Reserve is logical revision headroom, not a physical storage budget.
func compactRevisionAdvance(current, ceiling, reserve uint64, terminal bool) (uint64, bool) {
	if current == 0 || ceiling == 0 || reserve > ceiling || current >= ceiling {
		return 0, false
	}
	if !terminal && current >= ceiling-reserve {
		return 0, false
	}
	return current + 1, true
}

type compactV3SlotKind uint8

const (
	compactV3History compactV3SlotKind = iota + 1
	compactV3Pending
	compactV3Terminal
)

type compactV3Slot struct {
	Reference [32]byte // hash of exact independently verified evidence/intent
	Revision  uint64
}

// Signed evidence metadata, never a route grant or permission. The accepted
// reference authenticates the exact public ACK/readback; the paired pending
// digest is retained after atomic promotion, not silently discarded.
type compactV3HistoryMeta struct {
	Pending, Prior, Successor                                            [32]byte
	Request                                                              [16]byte
	Generation, PriorDeadline, Deadline, SourceRevision, GatewayRevision uint64
	Clock                                                                RoadmapACPRetentionClockFloorV2
}
type compactV3Lineage struct {
	Current, Prior, Device, ClientProof, Binding [32]byte
	Request, Session, Channel                    [16]byte
	Generation, Deadline, PriorDeadline          uint64
}
type compactV3OwnerSlots struct {
	Owner                     [32]byte
	History                   [2]compactV3Slot
	Latest, Pending, Terminal compactV3Slot
	HistoryMeta               [2]compactV3HistoryMeta
	LatestMeta                compactV3HistoryMeta
	Lineage                   compactV3Lineage
}
type compactV3Reservations struct {
	SourceFloor, GatewayFloor uint64
	ClockFloor                RoadmapACPRetentionClockFloorV2
	RetirementSourceFloor     uint64
	RetirementClockFloor      RoadmapACPRetentionClockFloorV2
	Profile                   [32]byte
	Revision                  uint64
	Replay                    compactV3ReplayCommitment
	Owners                    [4]compactV3OwnerSlots
}

func newCompactV3Reservations(p compactRetentionProfileV3) (compactV3Reservations, error) {
	var out compactV3Reservations
	pin, e := compactV3ProfileID(p)
	if e != nil {
		return out, e
	}
	out.Profile, out.Revision = pin, 1
	for i := 0; i < int(p.OwnerCount); i++ {
		out.Owners[i].Owner = p.Owners[i]
	}
	return out, nil
}

func validCompactV3Reservations(p compactRetentionProfileV3, s compactV3Reservations) bool {
	id, e := compactV3ProfileID(p)
	if e != nil || s.Profile != id || s.Revision == 0 || s.Revision > compactV3MaxRevision || !compactV3ReplayValidCommit(s.Replay) || uint64(s.Replay.Count)*3 > s.Revision-1 {
		return false
	}
	if s.Replay.Count == 0 {
		if s.RetirementSourceFloor != 0 || s.RetirementClockFloor != (RoadmapACPRetentionClockFloorV2{}) {
			return false
		}
	} else {
		if s.RetirementSourceFloor == 0 || !compactV3ClockMonotone(RoadmapACPRetentionClockFloorV2{}, s.RetirementClockFloor) {
			return false
		}
		if s.RetirementClockFloor.Sequence > s.ClockFloor.Sequence {
			if s.RetirementSourceFloor < s.SourceFloor || !compactV3ClockMonotone(s.ClockFloor, s.RetirementClockFloor) {
				return false
			}
		} else {
			if s.SourceFloor <= s.RetirementSourceFloor || !compactV3ClockMonotone(s.RetirementClockFloor, s.ClockFloor) {
				return false
			}
		}
	}
	refs := map[[32]byte]bool{}
	revisions := map[uint64]bool{}
	for i, row := range s.Owners {
		if i >= int(p.OwnerCount) {
			if row != (compactV3OwnerSlots{}) {
				return false
			}
			continue
		}
		if row.Owner != p.Owners[i] || (row.History[0] == (compactV3Slot{}) && row.History[1] != (compactV3Slot{})) {
			return false
		}
		if row.History[1] != (compactV3Slot{}) && row.History[0].Revision >= row.History[1].Revision {
			return false
		}
		if row.Latest != (compactV3Slot{}) && ((row.History[0] != (compactV3Slot{}) && row.History[0].Revision >= row.Latest.Revision) || (row.History[1] != (compactV3Slot{}) && row.History[1].Revision >= row.Latest.Revision)) {
			return false
		}
		for index, slot := range [...]compactV3Slot{row.History[0], row.History[1], row.Latest, row.Pending, row.Terminal} {
			if slot == (compactV3Slot{}) {
				continue
			}
			if slot.Reference == ([32]byte{}) || slot.Revision < 2 || slot.Revision > s.Revision || refs[slot.Reference] || revisions[slot.Revision] {
				return false
			}
			if index < 4 && slot.Revision > compactV3MaxRevision-compactV3TerminalRevisionReserve {
				return false
			}
			if index < 4 && row.Terminal != (compactV3Slot{}) && slot.Revision >= row.Terminal.Revision {
				return false
			}
			refs[slot.Reference], revisions[slot.Revision] = true, true
		}
	}
	if !validCompactV3TypedState(s) {
		return false
	}
	raw, e := json.Marshal(s)
	return e == nil && len(raw) <= compactV3ReservationMaxBytes
}

// Value-in/value-out; no side effects, no release, and no access granted.
// A later durable publisher must verify the evidence and atomically publish
// the returned state. Repeated exact slot reservation is idempotent only for
// that same owner and kind. Never clear ordinary evidence to make terminal room.
func compactV3Reserve(p compactRetentionProfileV3, s compactV3Reservations, owner [32]byte, kind compactV3SlotKind, reference [32]byte) (compactV3Reservations, bool, error) {
	return compactV3ReserveWithReplay(p, s, owner, kind, reference, nil)
}
func compactV3ReserveWithReplay(p compactRetentionProfileV3, s compactV3Reservations, owner [32]byte, kind compactV3SlotKind, reference [32]byte, records []compactV3ReplayRecord) (compactV3Reservations, bool, error) {
	indexed, e := compactV3ReplayForState(p, s, records)
	if e != nil || indexed.reference(reference) {
		return s, false, errLiveLab
	}

	if !validCompactV3Reservations(p, s) || owner == ([32]byte{}) || reference == ([32]byte{}) || kind < compactV3History || kind > compactV3Terminal {
		return s, false, errLiveLab
	}
	index := -1
	for i, row := range s.Owners {
		for _, m := range [...]compactV3HistoryMeta{row.HistoryMeta[0], row.HistoryMeta[1], row.LatestMeta} {
			if m.Pending == reference {
				return s, false, errLiveLab
			}
		}
		if row.Owner == owner {
			index = i
		}
		for k, slot := range [...]compactV3Slot{row.History[0], row.History[1], row.Latest, row.Pending, row.Terminal} {
			if slot.Reference != reference {
				continue
			}
			expectedKind := compactV3History
			if k == 2 {
				return s, false, errLiveLab
			} else if k == 3 {
				expectedKind = compactV3Pending
			} else if k == 4 {
				expectedKind = compactV3Terminal
			}
			if row.Owner == owner && kind == expectedKind && (kind == compactV3Terminal || row.Terminal == (compactV3Slot{})) {
				return s, false, nil
			}
			return s, false, errLiveLab
		}
	}
	if index < 0 {
		return s, false, errLiveLab
	}
	next, ok := compactRevisionAdvance(s.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, kind == compactV3Terminal)
	if !ok {
		return s, false, errLiveLab
	}
	out := s
	row := &out.Owners[index]
	if row.Terminal != (compactV3Slot{}) {
		return s, false, errLiveLab
	}
	slot := compactV3Slot{reference, next}
	switch kind {
	case compactV3History:
		if row.History[0] == (compactV3Slot{}) {
			row.History[0] = slot
		} else if row.History[1] == (compactV3Slot{}) {
			row.History[1] = slot
		} else {
			return s, false, errLiveLab
		}
	case compactV3Pending:
		if row.Pending != (compactV3Slot{}) {
			return s, false, errLiveLab
		}
		row.Pending = slot
	case compactV3Terminal:
		row.Terminal = slot
	}
	out.Revision = next
	if !validCompactV3Reservations(p, out) {
		return s, false, errLiveLab
	}
	return out, true, nil
}
