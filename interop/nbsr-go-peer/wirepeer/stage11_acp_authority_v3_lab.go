//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// Separate lab authority checkpoint/receipt domains. Legacy V2 floor,
// signatures and limits are not reused. The bounded exact replay inventory
// stores owner index, request ID and grant digest, one entry per generation.
const authorityV3ReplayWidth = 49
const authorityV3MaxGeneration uint64 = 256
const authorityV3WideMaxState = 1 << 20
const authorityV3MaxState = 128 << 10 // four owners, <=1024 binary replay entries + rows
const authorityV3CheckpointDomain = "NBSR isolated authority policy checkpoint v3\x00"
const authorityV3AppliedDomain = "NBSR isolated authority applied decision v3\x00"
const authorityV3OutcomeDomain = "NBSR isolated authority source outcome v3\x00"
const authorityV3InitialDomain = "NBSR isolated authority initial v3\x00"
const authorityV3TerminalDomain = "NBSR isolated authority terminal v3\x00"

type authorityV3Row struct {
	Owner, Device, Proof, Current, Binding [32]byte
	Session, Channel                       [16]byte
	Generation                             uint64
	Deadline, HardDeadline                 int64
	Terminal                               bool
	Pending                                acpSuccessorDecision
	LastApplied                            [32]byte
}
type authorityV3State struct {
	Profile, Previous, SourceCheckpoint [32]byte
	Revision, SourceFloor               uint64
	Rows                                [4]authorityV3Row
	WideRows                            [32]authorityV3Row `json:"-"`
	wide                                bool
	Replay                              []byte
}
type authorityV3InitialBody struct {
	Profile [32]byte
	Row     authorityV3Row
	Floor   RoadmapACPRetentionFloorV2
}
type authorityV3Initial struct {
	Body      authorityV3InitialBody
	Signature [64]byte
}
type authorityV3AppliedBody struct {
	Profile, Prior, Checkpoint, PriorSourceCheckpoint [32]byte
	Decision                                          acpSuccessorDecision
	AcceptedAt, PriorDeadline, HardDeadline           int64
	PriorSourceFloor                                  uint64
}
type authorityV3Applied struct {
	Body      authorityV3AppliedBody
	Signature [64]byte
}
type authorityV3OutcomeBody struct {
	Applied authorityV3Applied
	Floor   RoadmapACPRetentionFloorV2
}
type authorityV3Outcome struct {
	Body      authorityV3OutcomeBody
	Signature [64]byte
}
type authorityV3TerminalBody struct {
	Profile, Prior, Owner, Current, Pending [32]byte
	Revision                                uint64
}
type authorityV3Terminal struct {
	Body      authorityV3TerminalBody
	Signature [64]byte
}
type authorityV3Checkpoint struct {
	Body      authorityV3State
	Signature [64]byte
}
type authorityV3Store struct{ Dir string }

func authorityV3ProfilePin(p compactRetentionProfileV3) ([32]byte, error) {
	if authorityV3UsesWideRows(p) {
		if !authorityV3WideProfileOK(p) {
			return [32]byte{}, errLiveLab
		}
		raw, e := json.Marshal(p)
		if e != nil || len(raw) > 8192 {
			return [32]byte{}, errLiveLab
		}
		domain := "NBSR isolated actual authority wide32 profile v3\x00"
		if p.Version == authorityV3Stream64ProfileName {
			domain = "NBSR isolated actual authority stream64 profile v3\x00"
		} else if p.Version == authorityV3RefillProfileName {
			domain = "NBSR isolated actual authority stream64 refill256 profile v3\x00"
		} else if p.Version == authorityV3CommissionedProfileName {
			domain = "NBSR isolated actual authority commissioned32 profile v3\x00"
		}
		return sha256.Sum256(append([]byte(domain), raw...)), nil
	}
	q, e := compactV3ProfileID(p)
	if e != nil {
		return [32]byte{}, e
	}
	return sha256.Sum256(append([]byte("NBSR isolated actual authority profile v3\x00"), q[:]...)), nil
}
func authorityV3Bytes(domain string, v any, limit int) ([]byte, error) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > limit {
		return nil, errLiveLab
	}
	return append([]byte(domain), b...), nil
}
func authorityV3Sign(domain string, v any, key ed25519.PrivateKey, pin [32]byte, limit int) ([64]byte, error) {
	var z [64]byte
	if len(key) != ed25519.PrivateKeySize || [32]byte(key.Public().(ed25519.PublicKey)) != pin {
		return z, errLiveLab
	}
	msg, e := authorityV3Bytes(domain, v, limit)
	if e != nil {
		return z, e
	}
	return [64]byte(ed25519.Sign(key, msg)), nil
}
func authorityV3Verify(domain string, v any, sig [64]byte, pin [32]byte, limit int) bool {
	msg, e := authorityV3Bytes(domain, v, limit)
	return e == nil && pin != ([32]byte{}) && ed25519.Verify(pin[:], msg, sig[:])
}
func authorityV3FloorOK(p compactRetentionProfileV3, f RoadmapACPRetentionFloorV2) bool {
	return roadmapRetentionFloorOK(RoadmapACPRetentionConfigV2{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source, AnchorPin: p.Anchor, ClockPin: p.Clock}, f)
}
func authorityV3SameFloor(a, b RoadmapACPRetentionFloorV2) bool {
	return a.SourceOperator == b.SourceOperator && a.Profile == b.Profile && a.Generation == b.Generation && a.Checkpoint == b.Checkpoint && bytes.Equal(a.SignedEvidence, b.SignedEvidence)
}
func authorityV3Index(p compactRetentionProfileV3, owner [32]byte) int {
	owners := authorityV3Owners(&p)
	if p.OwnerCount > uint8(len(owners)) {
		return -1
	}
	for i := 0; i < int(p.OwnerCount); i++ {
		if owner == owners[i] && owner != ([32]byte{}) {
			return i
		}
	}
	return -1
}

// Only the separately signed commissioned profile admits an exact owner-only
// placeholder. Terminal placeholders are irreversible and have no replay.
func authorityV3Placeholder(p compactRetentionProfileV3, r authorityV3Row) bool {
	return p.Version == authorityV3CommissionedProfileName && r.Owner != ([32]byte{}) && r == (authorityV3Row{Owner: r.Owner, Terminal: r.Terminal})
}
func authorityV3RowValid(r authorityV3Row) bool {
	z := [32]byte{}
	n := [16]byte{}
	return r.Owner != z && r.Device != z && r.Proof != z && r.Current != z && ((r.Binding != z && r.Session != n && r.Channel != n) || (r.Generation == 1 && r.Binding == z && r.Session == n && r.Channel == n)) && r.Generation > 0 && r.Generation <= authorityV3MaxGeneration && r.Deadline > 0 && r.HardDeadline >= r.Deadline && uint64(r.HardDeadline) <= roadmapRetentionV2MaxUnix
}
func authorityV3DecisionValid(p compactRetentionProfileV3, d acpSuccessorDecision) bool {
	r := d.Request
	z := [32]byte{}
	n := [16]byte{}
	return authorityV3Index(p, d.Owner) >= 0 && r.Installation == p.Installation && r.Service == p.Service && r.Device != z && r.Proof != z && r.Binding != z && r.Session != n && r.Channel != n && r.Request != n && r.Previous != z && d.Successor != z && d.Successor != r.Previous && r.Generation > 0 && r.Generation < authorityV3MaxGeneration && d.Generation == r.Generation+1 && d.Revision > 1 && d.Revision <= compactV3MaxRevision-compactV3TerminalRevisionReserve-1 && r.Seconds > 0 && r.Seconds <= uint64(splitMultiMaxGrantTTL/time.Second) && d.IssuedAt > 0 && d.Deadline > 0 && uint64(d.Deadline) > d.IssuedAt
}
func authorityV3Matches(r authorityV3Row, d acpSuccessorDecision) bool {
	q := d.Request
	return !r.Terminal && r.Owner == d.Owner && r.Device == q.Device && r.Proof == q.Proof && r.Binding == q.Binding && r.Session == q.Session && r.Channel == q.Channel && r.Current == q.Previous && r.Generation == q.Generation && d.Deadline > r.Deadline && d.Deadline <= r.HardDeadline
}
func authorityV3ReplayAppend(raw []byte, i int, request [16]byte, digest [32]byte) []byte {
	out := append(bytes.Clone(raw), byte(i))
	out = append(out, request[:]...)
	return append(out, digest[:]...)
}
func authorityV3ReplayCheck(p compactRetentionProfileV3, s authorityV3State) bool {
	if p.OwnerCount > 32 || int(p.OwnerCount) > len(s.rows()) || len(s.Replay)%authorityV3ReplayWidth != 0 || len(s.Replay)/authorityV3ReplayWidth > int(p.OwnerCount)*int(authorityV3MaxGeneration) {
		return false
	}
	count := [32]uint64{}
	var last, previous [32][32]byte
	var lastReq [32][16]byte
	digests := map[[32]byte]uint8{}
	requests := map[[16]byte]bool{}
	for at := 0; at < len(s.Replay); at += authorityV3ReplayWidth {
		i := s.Replay[at]
		if i >= p.OwnerCount {
			return false
		}
		req := [16]byte(s.Replay[at+1 : at+17])
		d := [32]byte(s.Replay[at+17 : at+49])
		if d == ([32]byte{}) || digests[d] != 0 || (count[i] == 0) != (req == ([16]byte{})) || count[i] >= authorityV3MaxGeneration {
			return false
		}
		if req != ([16]byte{}) {
			if requests[req] {
				return false
			}
			requests[req] = true
		}
		count[i]++
		previous[i], last[i], lastReq[i] = last[i], d, req
		digests[d] = i + 1
	}
	for i := 0; i < int(p.OwnerCount); i++ {
		r := s.rows()[i]
		if authorityV3Placeholder(p, r) {
			if count[i] != 0 {
				return false
			}
			continue
		}
		want := r.Generation
		if r.Pending != (acpSuccessorDecision{}) {
			want++
			if last[i] != r.Pending.Successor || previous[i] != r.Current || lastReq[i] != r.Pending.Request.Request {
				return false
			}
		} else if last[i] != r.Current {
			return false
		}
		if count[i] != want || digests[r.Current] != uint8(i+1) {
			return false
		}
	}
	return true
}
func authorityV3StateValid(p compactRetentionProfileV3, s authorityV3State) bool {
	profile, e := authorityV3ProfilePin(p)
	if s.wide != (authorityV3UsesWideRows(p)) || (s.wide && s.Rows != ([4]authorityV3Row{})) || (!s.wide && s.WideRows != ([32]authorityV3Row{})) {
		return false
	}
	if e != nil || s.Profile != profile || s.Revision == 0 || s.Revision > compactV3MaxRevision || (s.Revision == 1) != (s.Previous == ([32]byte{})) || s.SourceFloor == 0 || s.SourceCheckpoint == ([32]byte{}) {
		return false
	}
	devices, proofs := map[[32]byte]bool{}, map[[32]byte]bool{}
	pending := 0
	for i, r := range s.rows() {
		if i >= int(p.OwnerCount) {
			if r != (authorityV3Row{}) {
				return false
			}
			continue
		}
		if r.Owner != authorityV3Owners(&p)[i] {
			return false
		}
		if authorityV3Placeholder(p, r) {
			continue
		}
		if !authorityV3RowValid(r) || devices[r.Device] || proofs[r.Proof] {
			return false
		}
		devices[r.Device] = true
		proofs[r.Proof] = true
		if r.Pending != (acpSuccessorDecision{}) {
			if !authorityV3DecisionValid(p, r.Pending) || !authorityV3Matches(r, r.Pending) || r.Pending.Revision > s.Revision {
				return false
			}
			pending++
		}
		if r.Generation > 1 && r.LastApplied == ([32]byte{}) {
			return false
		}
	}
	return pending <= 1 && authorityV3ReplayCheck(p, s)
}
func (s *authorityV3State) allows(owner, device, proof, digest [32]byte, now int64, newUse bool) bool {
	for _, r := range s.rows() {
		if r.Owner == owner && owner != ([32]byte{}) && !r.Terminal && r.Device == device && r.Proof == proof && r.Current == digest && now > 0 && now < r.Deadline && now < r.HardDeadline {
			return !newUse || r.Pending == (acpSuccessorDecision{})
		}
	}
	return false
}
func signAuthorityV3Initial(p compactRetentionProfileV3, r authorityV3Row, f RoadmapACPRetentionFloorV2, key ed25519.PrivateKey) (authorityV3Initial, error) {
	profile, e := authorityV3ProfilePin(p)
	b := authorityV3InitialBody{Profile: profile, Row: r, Floor: f}
	if e != nil || p.Version == authorityV3CommissionedProfileName || !authorityV3FloorOK(p, f) || !authorityV3RowValid(r) || r.Generation != 1 || r.Terminal || r.Pending != (acpSuccessorDecision{}) || r.LastApplied != ([32]byte{}) {
		return authorityV3Initial{}, errLiveLab
	}
	sig, e := authorityV3Sign(authorityV3InitialDomain, b, key, p.Source, renewalLabMaxBody)
	return authorityV3Initial{b, sig}, e
}
func validAuthorityV3Applied(p compactRetentionProfileV3, proof authorityV3Applied) bool {
	b := proof.Body
	profile, e := authorityV3ProfilePin(p)
	d := b.Decision
	return e == nil && b.Profile == profile && b.Prior != ([32]byte{}) && b.Checkpoint != ([32]byte{}) && b.Checkpoint != b.Prior && b.PriorSourceFloor > 0 && b.PriorSourceCheckpoint != ([32]byte{}) &&
		authorityV3DecisionValid(p, d) && b.AcceptedAt > 0 && b.AcceptedAt < b.PriorDeadline && d.Deadline > b.PriorDeadline && d.Deadline <= b.HardDeadline && d.IssuedAt <= uint64(b.AcceptedAt) && uint64(d.Deadline-b.AcceptedAt) <= d.Request.Seconds && uint64(b.HardDeadline) <= roadmapRetentionV2MaxUnix && authorityV3Verify(authorityV3AppliedDomain, b, proof.Signature, p.Gateway, renewalLabMaxBody)
}

// Source must verify the exact externally expected applied checkpoint,
// not merely a valid gateway signature or a pin inferred from disk.
func verifyAuthorityV3AppliedCheckpoint(s authorityV3Store, p compactRetentionProfileV3, pin [32]byte, proof authorityV3Applied, expected acpSuccessorDecision) error {
	b := proof.Body
	if !validAuthorityV3Applied(p, proof) || b.Decision != expected || b.Checkpoint != pin {
		return errLiveLab
	}
	st, e := s.read(p, pin)
	i := authorityV3Index(p, expected.Owner)
	if e != nil || i < 0 || st.Previous != b.Prior || st.Revision != expected.Revision || st.SourceFloor != b.PriorSourceFloor || st.SourceCheckpoint != b.PriorSourceCheckpoint || st.rows()[i].Pending != expected ||
		st.rows()[i].Deadline != b.PriorDeadline || st.rows()[i].HardDeadline != b.HardDeadline {
		return errLiveLab
	}
	return nil
}
func signAuthorityV3Outcome(s authorityV3Store, p compactRetentionProfileV3, pin [32]byte, proof authorityV3Applied, expected acpSuccessorDecision, f RoadmapACPRetentionFloorV2, key ed25519.PrivateKey) (authorityV3Outcome, error) {
	b := authorityV3OutcomeBody{Applied: proof, Floor: f}
	if verifyAuthorityV3AppliedCheckpoint(s, p, pin, proof, expected) != nil || !authorityV3FloorOK(p, f) || f.Generation <= proof.Body.PriorSourceFloor {
		return authorityV3Outcome{}, errLiveLab
	}
	sig, e := authorityV3Sign(authorityV3OutcomeDomain, b, key, p.Source, renewalLabMaxBody)
	return authorityV3Outcome{b, sig}, e
}
func verifyAuthorityV3Outcome(p compactRetentionProfileV3, a authorityV3Outcome, f RoadmapACPRetentionFloorV2) bool {
	return validAuthorityV3Applied(p, a.Body.Applied) && authorityV3FloorOK(p, f) && authorityV3SameFloor(a.Body.Floor, f) && f.Generation > a.Body.Applied.Body.PriorSourceFloor && authorityV3Verify(authorityV3OutcomeDomain, a.Body, a.Signature, p.Source, renewalLabMaxBody)
}
func signAuthorityV3Terminal(p compactRetentionProfileV3, prior [32]byte, r authorityV3Row, revision uint64, key ed25519.PrivateKey) (authorityV3Terminal, error) {
	profile, e := authorityV3ProfilePin(p)
	b := authorityV3TerminalBody{Profile: profile, Prior: prior, Owner: r.Owner, Current: r.Current, Pending: r.Pending.Successor, Revision: revision}
	if e != nil || prior == ([32]byte{}) || r.Terminal || (!authorityV3RowValid(r) && !authorityV3Placeholder(p, r)) || revision < 2 || revision > compactV3MaxRevision {
		return authorityV3Terminal{}, errLiveLab
	}
	sig, e := authorityV3Sign(authorityV3TerminalDomain, b, key, p.Operator, renewalLabMaxBody)
	return authorityV3Terminal{b, sig}, e
}

// Single bounded signed checkpoint with external expected pin and cooperative
// writer lock. A crash-left temporary or unknown file fails closed, not repair.
func (s authorityV3Store) inventory(empty, locked bool) bool {
	if !coldOwnedDir(s.Dir) {
		return false
	}
	rows, e := os.ReadDir(s.Dir)
	if e != nil || len(rows) > 2 {
		return false
	}
	state, lock := false, false
	for _, r := range rows {
		if !r.Type().IsRegular() {
			return false
		}
		switch r.Name() {
		case coldCheckpointFile:
			state = true
		case compactV3WriterLock:
			lock = true
		default:
			return false
		}
	}
	return state != empty && (!locked || lock)
}
func (s authorityV3Store) lock(run func() error) (result error) {
	if !coldOwnedDir(s.Dir) {
		return errLiveLab
	}
	path := filepath.Join(s.Dir, compactV3WriterLock)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	st, e := f.Stat()
	if e != nil {
		_ = f.Close()
		return e
	}
	defer func() {
		ce := f.Close()
		now, e := os.Lstat(path)
		if e != nil || !os.SameFile(st, now) {
			result = errors.Join(result, ce, errLiveLab)
			return
		}
		result = errors.Join(result, ce, os.Remove(path))
	}()
	return run()
}
func (s authorityV3Store) read(p compactRetentionProfileV3, expected [32]byte) (authorityV3State, error) {
	var z authorityV3State
	if expected == ([32]byte{}) || !s.inventory(false, false) {
		return z, errLiveLab
	}
	raw, e := readColdCheckpoint(s.Dir)
	if e != nil || len(raw) > authorityV3StateLimit(p) || sha256.Sum256(raw) != expected {
		return z, errLiveLab
	}
	var cp authorityV3Checkpoint
	if json.Unmarshal(raw, &cp) != nil || !authorityV3StateValid(p, cp.Body) || !authorityV3Verify(authorityV3CheckpointDomain, cp.Body, cp.Signature, p.Gateway, authorityV3StateLimit(p)) {
		return z, errLiveLab
	}
	canonical, e := json.Marshal(cp)
	if e != nil || !bytes.Equal(canonical, raw) {
		return z, errLiveLab
	}
	return cp.Body, nil
}
func (s authorityV3Store) publish(p compactRetentionProfileV3, st authorityV3State, key ed25519.PrivateKey) ([32]byte, error) {
	var z [32]byte
	if !authorityV3StateValid(p, st) {
		return z, errLiveLab
	}
	sig, e := authorityV3Sign(authorityV3CheckpointDomain, st, key, p.Gateway, authorityV3StateLimit(p))
	if e != nil {
		return z, e
	}
	raw, e := json.Marshal(authorityV3Checkpoint{st, sig})
	if e != nil || len(raw) > authorityV3StateLimit(p) {
		return z, errLiveLab
	}
	if e = writeColdCheckpoint(s.Dir, raw); e != nil {
		return z, e
	}
	pin := sha256.Sum256(raw)
	got, e := s.read(p, pin)
	if e != nil || got.Revision != st.Revision {
		return z, errLiveLab
	}
	actual, e := json.Marshal(got)
	want, f := json.Marshal(st)
	if e != nil || f != nil || !bytes.Equal(actual, want) {
		return z, errLiveLab
	}
	return pin, nil
}
func (s authorityV3Store) provision(p compactRetentionProfileV3, initial []authorityV3Initial, f RoadmapACPRetentionFloorV2, key ed25519.PrivateKey) (pin [32]byte, e error) {
	e = s.lock(func() error {
		profile, e := authorityV3ProfilePin(p)
		if e != nil || p.Version == authorityV3CommissionedProfileName || !s.inventory(true, true) || len(initial) != int(p.OwnerCount) || !authorityV3FloorOK(p, f) {
			return errLiveLab
		}
		st := authorityV3State{wide: authorityV3UsesWideRows(p), Profile: profile, Revision: 1, SourceFloor: f.Generation, SourceCheckpoint: f.Checkpoint}
		for _, in := range initial {
			b := in.Body
			i := authorityV3Index(p, b.Row.Owner)
			if i < 0 || st.rows()[i] != (authorityV3Row{}) || b.Profile != profile || !authorityV3SameFloor(b.Floor, f) || b.Row.Generation != 1 || b.Row.Pending != (acpSuccessorDecision{}) || b.Row.Terminal || !authorityV3Verify(authorityV3InitialDomain, b, in.Signature, p.Source, renewalLabMaxBody) {
				return errLiveLab
			}
			st.rows()[i] = b.Row
			st.Replay = authorityV3ReplayAppend(st.Replay, i, [16]byte{}, b.Row.Current)
		}
		pin, e = s.publish(p, st, key)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}
func (s authorityV3Store) prepare(p compactRetentionProfileV3, expected [32]byte, d acpSuccessorDecision, signed renewalLabSignedRequest, now int64, key ed25519.PrivateKey) (proof authorityV3Applied, pin [32]byte, e error) {
	e = s.lock(func() error {
		st, e := s.read(p, expected)
		if e != nil {
			return e
		}
		i := authorityV3Index(p, d.Owner)
		msg, e := renewalLabSigningBytes(renewalLabRequestDomain, d.Request)
		if e != nil || signed.Body != d.Request || !ed25519.Verify(d.Request.Proof[:], msg, signed.Signature[:]) || i < 0 || !authorityV3DecisionValid(p, d) || !authorityV3Matches(st.rows()[i], d) || d.Revision != st.Revision+1 || now <= 0 || d.IssuedAt > uint64(now) || d.Deadline-now > int64(d.Request.Seconds) || now >= st.rows()[i].Deadline {
			return errLiveLab
		}
		for _, r := range st.rows() {
			if r.Pending != (acpSuccessorDecision{}) {
				return errLiveLab
			}
		}
		old := st.rows()[i]
		b := authorityV3AppliedBody{Profile: st.Profile, Prior: expected, Decision: d, AcceptedAt: now, PriorDeadline: old.Deadline, HardDeadline: old.HardDeadline, PriorSourceFloor: st.SourceFloor, PriorSourceCheckpoint: st.SourceCheckpoint}
		st.Revision = d.Revision
		st.Previous = expected
		st.rows()[i].Pending = d
		st.Replay = authorityV3ReplayAppend(st.Replay, i, d.Request.Request, d.Successor)
		pin, e = s.publish(p, st, key)
		if e != nil {
			return e
		}
		b.Checkpoint = pin
		sig, e := authorityV3Sign(authorityV3AppliedDomain, b, key, p.Gateway, renewalLabMaxBody)
		if e != nil {
			return e
		}
		proof = authorityV3Applied{b, sig}
		if !validAuthorityV3Applied(p, proof) {
			return errLiveLab
		}
		return nil
	})
	if e != nil {
		return authorityV3Applied{}, [32]byte{}, e
	}
	return
}
func (s authorityV3Store) confirm(p compactRetentionProfileV3, expected [32]byte, a authorityV3Outcome, f RoadmapACPRetentionFloorV2, now int64, key ed25519.PrivateKey) (pin [32]byte, e error) {
	e = s.lock(func() error {
		st, e := s.read(p, expected)
		if e != nil || !verifyAuthorityV3Outcome(p, a, f) {
			return errLiveLab
		}
		b := a.Body.Applied.Body
		d := b.Decision
		i := authorityV3Index(p, d.Owner)
		if i < 0 || b.Checkpoint != expected || b.Prior != st.Previous || d.Revision != st.Revision || b.PriorSourceFloor != st.SourceFloor || b.PriorSourceCheckpoint != st.SourceCheckpoint || st.rows()[i].Pending != d ||
			b.PriorDeadline != st.rows()[i].Deadline || b.HardDeadline != st.rows()[i].HardDeadline || now < b.AcceptedAt || now >= b.PriorDeadline || now >= d.Deadline {
			return errLiveLab
		}
		next, ok := compactRevisionAdvance(st.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, false)
		if !ok {
			return errLiveLab
		}
		raw, _ := json.Marshal(a.Body.Applied)
		r := &st.rows()[i]
		r.LastApplied = sha256.Sum256(raw)
		r.Current = d.Successor
		r.Generation = d.Generation
		r.Deadline = d.Deadline
		r.Pending = acpSuccessorDecision{}
		st.Previous = expected
		st.Revision = next
		st.SourceFloor = f.Generation
		st.SourceCheckpoint = f.Checkpoint
		pin, e = s.publish(p, st, key)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}
func (s authorityV3Store) revoke(p compactRetentionProfileV3, expected [32]byte, t authorityV3Terminal, key ed25519.PrivateKey) (pin [32]byte, e error) {
	e = s.lock(func() error {
		st, e := s.read(p, expected)
		if e != nil {
			return e
		}
		b := t.Body
		i := authorityV3Index(p, b.Owner)
		next, ok := compactRevisionAdvance(st.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, true)
		if i < 0 || !ok || b.Profile != st.Profile || b.Prior != expected || b.Revision != next || st.rows()[i].Terminal || b.Current != st.rows()[i].Current || b.Pending != st.rows()[i].Pending.Successor || !authorityV3Verify(authorityV3TerminalDomain, b, t.Signature, p.Operator, renewalLabMaxBody) {
			return errLiveLab
		}
		// Terminal disposition of a pending successor must never free replay.
		// Retain the spent pending generation via terminal current identity;
		// no permission can be restored for this owner.
		r := &st.rows()[i]
		if r.Pending != (acpSuccessorDecision{}) {
			r.Current = r.Pending.Successor
			r.Generation = r.Pending.Generation
			r.Deadline = r.Pending.Deadline
			raw, _ := json.Marshal(r.Pending)
			r.LastApplied = sha256.Sum256(raw)
			r.Pending = acpSuccessorDecision{}
		}
		r.Terminal = true
		st.Previous = expected
		st.Revision = next
		pin, e = s.publish(p, st, key)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}

// bindSession is invoked only after verified ROUTE_ACCEPT and TLS exporter
// derivation. The signed durable CAS consumes an initially unbound grant
// once, without changing its authorized lifetime or source lineage.
func (s authorityV3Store) bindSession(p compactRetentionProfileV3, expected, owner, device, proof, digest, binding [32]byte, session, channel [16]byte, now int64, key ed25519.PrivateKey) (pin [32]byte, e error) {
	e = s.lock(func() error {
		st, e := s.read(p, expected)
		if e != nil {
			return e
		}
		i := authorityV3Index(p, owner)
		if i < 0 || binding == ([32]byte{}) || session == ([16]byte{}) || channel == ([16]byte{}) || !st.allows(owner, device, proof, digest, now, true) {
			return errLiveLab
		}
		old := st.rows()[i]
		if old.Generation != 1 || old.Binding != ([32]byte{}) || old.Session != ([16]byte{}) || old.Channel != ([16]byte{}) {
			return errLiveLab
		}
		for _, row := range st.rows() {
			if row.Pending != (acpSuccessorDecision{}) || row.Binding == binding || row.Session == session || row.Channel == channel {
				return errLiveLab
			}
		}
		next, ok := compactRevisionAdvance(st.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, false)
		if !ok {
			return errLiveLab
		}
		st.rows()[i].Binding, st.rows()[i].Session, st.rows()[i].Channel = binding, session, channel
		st.Previous, st.Revision = expected, next
		pin, e = s.publish(p, st, key)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}

// Bounded lab-only source-side proof surface. Callers provision the profile
// and expected checkpoint independently; no gateway signing secret crosses
// the boundary. Source must check its actual durable Prepared/Issued row
// before signing; this verifier checks the gateway side of that contract.
type RoadmapAuthorityV3Profile = compactRetentionProfileV3
type RoadmapAuthorityV3Decision = acpSuccessorDecision
type RoadmapAuthorityV3Applied = authorityV3Applied
type RoadmapAuthorityV3Outcome = authorityV3Outcome
type RoadmapAuthorityV3Request = renewalLabRequest

func VerifyRoadmapAuthorityV3Applied(dir string, profile RoadmapAuthorityV3Profile, pin [32]byte, applied RoadmapAuthorityV3Applied, expected RoadmapAuthorityV3Decision) error {
	return verifyAuthorityV3AppliedCheckpoint(authorityV3Store{Dir: dir}, profile, pin, applied, expected)
}
func SignRoadmapAuthorityV3Outcome(dir string, profile RoadmapAuthorityV3Profile, pin [32]byte, applied RoadmapAuthorityV3Applied, expected RoadmapAuthorityV3Decision, floor RoadmapACPRetentionFloorV2, key ed25519.PrivateKey) (RoadmapAuthorityV3Outcome, error) {
	return signAuthorityV3Outcome(authorityV3Store{Dir: dir}, profile, pin, applied, expected, floor, key)
}

// Initial and terminal evidence use the independent V3 domains, not
// legacy withdrawal signatures or source assertions.
type RoadmapAuthorityV3Row = authorityV3Row
type RoadmapAuthorityV3Initial = authorityV3Initial
type RoadmapAuthorityV3Terminal = authorityV3Terminal

func SignRoadmapAuthorityV3Initial(p RoadmapAuthorityV3Profile, row RoadmapAuthorityV3Row, f RoadmapACPRetentionFloorV2, key ed25519.PrivateKey) (RoadmapAuthorityV3Initial, error) {
	return signAuthorityV3Initial(p, row, f, key)
}
func VerifyRoadmapAuthorityV3Terminal(dir string, p RoadmapAuthorityV3Profile, pin [32]byte, t RoadmapAuthorityV3Terminal, owner, digest [32]byte) error {
	body := t.Body
	st, e := (authorityV3Store{Dir: dir}).read(p, pin)
	i := authorityV3Index(p, owner)
	if e != nil || i < 0 || body.Profile != st.Profile || body.Owner != owner || body.Current != digest || body.Pending != ([32]byte{}) || body.Prior != st.Previous || body.Revision != st.Revision ||
		!st.rows()[i].Terminal || st.rows()[i].Current != digest || st.rows()[i].Pending != (acpSuccessorDecision{}) ||
		!authorityV3Verify(authorityV3TerminalDomain, body, t.Signature, p.Operator, renewalLabMaxBody) {
		return errLiveLab
	}
	return nil
}

// Verifies the public applied receipt without a mutable gateway directory.
// Used only with a separately pinned, source-signed historical expectation.
func VerifyRoadmapAuthorityV3AppliedSignature(p RoadmapAuthorityV3Profile, a RoadmapAuthorityV3Applied) error {
	if !validAuthorityV3Applied(p, a) {
		return errLiveLab
	}
	return nil
}

// An unresolved pair is terminal only if the exact signed applied checkpoint
// was the preceding durable head and both prior/successor were disposed.
func VerifyRoadmapAuthorityV3PendingTerminal(dir string, p RoadmapAuthorityV3Profile, pin [32]byte, t RoadmapAuthorityV3Terminal, applied RoadmapAuthorityV3Applied) error {
	if !validAuthorityV3Applied(p, applied) {
		return errLiveLab
	}
	b, d := t.Body, applied.Body.Decision
	st, e := (authorityV3Store{Dir: dir}).read(p, pin)
	i := authorityV3Index(p, d.Owner)
	if e != nil || i < 0 || b.Profile != st.Profile || b.Prior != applied.Body.Checkpoint || st.Previous != b.Prior || b.Owner != d.Owner || b.Current != d.Request.Previous || b.Pending != d.Successor || b.Revision != d.Revision+1 || b.Revision != st.Revision || !authorityV3Verify(authorityV3TerminalDomain, b, t.Signature, p.Operator, renewalLabMaxBody) {
		return errLiveLab
	}
	row := st.rows()[i]
	raw, e := json.Marshal(d)
	if e != nil || !row.Terminal || row.Current != d.Successor || row.Generation != d.Generation || row.Deadline != d.Deadline || row.Pending != (acpSuccessorDecision{}) || row.LastApplied != sha256.Sum256(raw) || row.Device != d.Request.Device || row.Proof != d.Request.Proof || row.Binding != d.Request.Binding || row.Session != d.Request.Session || row.Channel != d.Request.Channel {
		return errLiveLab
	}
	return nil
}
