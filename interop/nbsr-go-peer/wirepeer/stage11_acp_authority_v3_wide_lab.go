//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"encoding/json"
)

const authorityV3WideProfileName = "authority-retention-v3-wide32"
const authorityV3Stream64ProfileName = "authority-retention-v3-stream64"
const authorityV3RefillProfileName = "authority-retention-v3-stream64-refill256"
const authorityV3CommissionedProfileName = "authority-retention-v3-commissioned32"

func authorityV3RefillEnabled(p compactRetentionProfileV3) bool {
	if p.Version != authorityV3RefillProfileName && p.Version != authorityV3CommissionedProfileName {
		return false
	}
	_, e := authorityV3ProfilePin(p)
	return e == nil
}

func authorityV3UsesWideRows(p compactRetentionProfileV3) bool {
	return p.Version == authorityV3WideProfileName || p.Version == authorityV3Stream64ProfileName || p.Version == authorityV3RefillProfileName || p.Version == authorityV3CommissionedProfileName
}
func authorityV3Stream64Enabled(p compactRetentionProfileV3) bool {
	if p.Version != authorityV3Stream64ProfileName {
		return false
	}
	_, e := authorityV3ProfilePin(p)
	return e == nil
}

func authorityV3Owners(p *compactRetentionProfileV3) [][32]byte {
	if authorityV3UsesWideRows(*p) {
		return p.WideOwners[:]
	}
	return p.Owners[:]
}
func authorityV3WideProfileOK(p compactRetentionProfileV3) bool {
	minOwners := uint8(5)
	if p.Version == authorityV3CommissionedProfileName {
		minOwners = 1
	}
	if p.Version == authorityV3Stream64ProfileName || p.Version == authorityV3RefillProfileName {
		minOwners = 2
	}
	if !authorityV3UsesWideRows(p) || p.OwnerCount < minOwners || p.OwnerCount > 32 || p.Owners != ([4][32]byte{}) || !compactV3ProfileFieldsOK(p) {
		return false
	}
	for i, id := range p.WideOwners {
		if i >= int(p.OwnerCount) {
			if id != ([32]byte{}) {
				return false
			}
			continue
		}
		if id == ([32]byte{}) || (i > 0 && bytes.Compare(p.WideOwners[i-1][:], id[:]) >= 0) {
			return false
		}
	}
	return true
}

type authorityV3ProfileJSON compactRetentionProfileV3
type authorityV3ProfileWire struct {
	authorityV3ProfileJSON
	WideOwners *[32][32]byte `json:",omitempty"`
}

func (p compactRetentionProfileV3) MarshalJSON() ([]byte, error) {
	w := authorityV3ProfileWire{authorityV3ProfileJSON: authorityV3ProfileJSON(p)}
	if authorityV3UsesWideRows(p) {
		w.WideOwners = &p.WideOwners
	} else if p.WideOwners != ([32][32]byte{}) {
		return nil, errLiveLab
	}
	return json.Marshal(w)
}
func (p *compactRetentionProfileV3) UnmarshalJSON(raw []byte) error {
	var w authorityV3ProfileWire
	if e := json.Unmarshal(raw, &w); e != nil {
		return e
	}
	q := compactRetentionProfileV3(w.authorityV3ProfileJSON)
	if (authorityV3UsesWideRows(q)) != (w.WideOwners != nil) {
		return errLiveLab
	}
	if w.WideOwners != nil {
		q.WideOwners = *w.WideOwners
		if !authorityV3WideProfileOK(q) {
			return errLiveLab
		}
		canonical, e := json.Marshal(q)
		if e != nil || !bytes.Equal(canonical, raw) {
			return errLiveLab
		}
	}
	*p = q
	return nil
}
func (s *authorityV3State) rows() []authorityV3Row {
	if s.wide {
		return s.WideRows[:]
	}
	return s.Rows[:]
}
func authorityV3StateLimit(p compactRetentionProfileV3) int {
	if authorityV3UsesWideRows(p) {
		return authorityV3WideMaxState
	}
	return authorityV3MaxState
}

type authorityV3StateJSON authorityV3State
type authorityV3StateWire struct {
	authorityV3StateJSON
	WideRows *[32]authorityV3Row `json:",omitempty"`
}

func (s authorityV3State) MarshalJSON() ([]byte, error) {
	w := authorityV3StateWire{authorityV3StateJSON: authorityV3StateJSON(s)}
	if s.wide {
		w.WideRows = &s.WideRows
	} else if s.WideRows != ([32]authorityV3Row{}) {
		return nil, errLiveLab
	}
	return json.Marshal(w)
}
func (s *authorityV3State) UnmarshalJSON(raw []byte) error {
	var w authorityV3StateWire
	if e := json.Unmarshal(raw, &w); e != nil {
		return e
	}
	q := authorityV3State(w.authorityV3StateJSON)
	if w.WideRows != nil {
		q.wide = true
		q.WideRows = *w.WideRows
		canonical, e := json.Marshal(q)
		if e != nil || !bytes.Equal(canonical, raw) {
			return errLiveLab
		}
	}
	*s = q
	return nil
}
