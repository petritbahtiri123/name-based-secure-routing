//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// Test-only mathematical transition model. NOT the live gateway, wire, or
// a real time/capacity benchmark. All authority is synthetic and pinned.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestSplitCompactModelBoundedProof(t *testing.T) {
	f := newCompactFixture(t, true, 6, 4)
	b := f.issue(0, 1000000)
	base := f.state()
	writes := f.store.writes
	pin := f.pin
	if rev, e := f.applyGrant(b); e != nil || rev != base.Revision || f.pin != pin || f.store.writes != writes {
		t.Fatal("cached retry wrote or changed revision", e)
	}
	// A fresh *uncommitted* sample cannot be used to extend even a cache hit.
	f.setClock(10)
	if _, e := f.applyGrant(b); e == nil || f.pin != pin || f.store.writes != writes {
		t.Fatal("uncheckpointed clock sample changed cached retry policy")
	}
	var pairs []compactSigned[compactPair]
	var oldGrant compactSigned[compactGrant]
	for i := 1; i <= 5; i++ {
		f.issue(i, 20)
		g := f.issue(i, 30)
		if i == 1 {
			oldGrant = g
		}
		if i < 5 {
			pairs = append(pairs, f.withdraw(i))
		}
	}
	old := f.state()
	oldPin := f.pin
	oldWrites := f.store.writes
	if _, e := f.tryWithdraw(5); e == nil || f.pin != oldPin || f.store.writes != oldWrites {
		t.Fatal("bounded pending window bypassed")
	}
	if len(old.Pending) != 4 {
		t.Fatal("expected full bounded window")
	}
	proof, headPin := f.sourceProof(pairs[0], 1, 10, "terminal")
	f.setClock(20)
	if e := f.prune(proof, headPin); e == nil {
		t.Fatal("prior expiry released unexpired successor")
	}
	f.setClock(29)
	if e := f.prune(proof, headPin); e == nil {
		t.Fatal("old source terminal signed time was treated as trusted expiry")
	}
	f.setClock(30)
	realClockPin := f.clockPin
	f.clockPin[0] ^= 1
	if e := f.prune(proof, headPin); e == nil {
		t.Fatal("untrusted clock pin accepted")
	}
	f.clockPin = realClockPin
	if e := f.prune(compactWithdrawalProof{}, headPin); e == nil {
		t.Fatal("missing proof accepted")
	}
	early, earlyPin := f.sourceProof(pairs[0], 1, 29, "expired_allowed")
	if e := f.prune(early, earlyPin); e == nil {
		t.Fatal("source-signed early expiry outcome accepted")
	}
	wrong := proof
	wrong.Outcome.Signature[0] ^= 1
	if e := f.prune(wrong, headPin); e == nil {
		t.Fatal("tampered source proof accepted")
	}
	wrong = proof
	wrong.Pair = pairs[1]
	if e := f.prune(wrong, headPin); e == nil {
		t.Fatal("cross-owner source proof accepted")
	}
	badPin := headPin
	badPin[0] ^= 1
	if e := f.prune(proof, badPin); e == nil {
		t.Fatal("untrusted source head accepted")
	}
	if e := f.prune(proof, headPin); e != nil {
		t.Fatal(e)
	}
	after := f.state()
	if after.Revision != old.Revision+1 || len(after.Pending) != 3 {
		t.Fatal("compaction did not advance logical revision / reduce retained pairs")
	}
	if _, e := openCompact(f.store, f.trust, oldPin); e == nil {
		t.Fatal("old external anchor restored")
	}
	if !f.permits(b) {
		t.Fatal("unaffected owner lost permission")
	}
	if _, e := f.applyGrant(oldGrant); e == nil {
		t.Fatal("expired original replay allowed after prune")
	}
	forged := oldGrant.Body
	forged.Expires = 100
	forged.NotBefore = 30
	forged.Request = randomFixtureID()
	if _, e := f.applyGrant(f.signGrant(forged)); e == nil {
		t.Fatal("old generation signed with new expiry accepted")
	}
	wrongPrevious := f.makeGrant(1, 60).Body
	wrongPrevious.Previous[0] ^= 1
	if _, e := f.applyGrant(f.signGrant(wrongPrevious)); e == nil {
		t.Fatal("wrong previous digest accepted")
	}
	fresh := f.issue(1, 60)
	if !f.permits(fresh) || !f.permits(b) {
		t.Fatal("fresh authorized owner or unaffected owner denied")
	}
	f.withdraw(5)
	if len(f.state().Pending) != 4 {
		t.Fatal("retention capacity did not reopen")
	}
	p2, p2pin := f.sourceProof(pairs[1], 1, 10, "terminal")
	if e := f.prune(p2, p2pin); e == nil {
		t.Fatal("stale source CAS/head accepted")
	}
	f.setClock(29)
	if _, e := f.applyGrant(f.makeGrant(1, 80)); e == nil {
		t.Fatal("signed clock rollback accepted")
	}
	f.setClock(30)
	p2, p2pin = f.sourceProof(pairs[1], 2, 30, "expired_allowed")
	if e := f.prune(p2, p2pin); e != nil {
		t.Fatal(e)
	}
	if !f.permits(b) {
		t.Fatal("unrelated owner denied after second prune")
	}
	sameSeq := f.clock
	altered := sameSeq.Body
	altered.Time++
	changed, e := compactSign("clock", altered, f.clockKey)
	if e != nil {
		t.Fatal(e)
	}
	f.clock = changed
	f.clockPin = compactHash(changed)
	if _, e = f.applyGrant(f.makeGrant(1, 100)); e == nil {
		t.Fatal("signed clock sequence reused with a changed timestamp")
	}
	f.clock = sameSeq
	f.clockPin = compactHash(sameSeq)
	wrongTrust := f.trust
	wrongTrust.Clock = wrongTrust.Gateway
	if _, e = openCompact(f.store, wrongTrust, f.pin); e == nil {
		t.Fatal("clock/gateway role confusion")
	}
}

func TestSplitCompactModelPublicationFaults(t *testing.T) {
	for _, fault := range []int{1, 2, 3} {
		t.Run(string(rune('0'+fault)), func(t *testing.T) {
			f := newCompactFixture(t, true, 2, 2)
			old := f.pin
			genesis := f.state()
			rev := genesis.Revision
			writes := f.store.writes
			g := f.makeGrant(0, 100)
			f.store.fault = fault
			if _, e := f.applyGrant(g); e == nil || f.pin != old {
				t.Fatal("uncertain publication returned usable new pin")
			}
			f.store.fault = 0
			state, e := openCompact(f.store, f.trust, old)
			if fault == 1 {
				if e != nil || state.Revision != rev || f.store.writes != writes {
					t.Fatal("pre-write failure changed durable state", e)
				}
			} else if e == nil {
				t.Fatal("partial or unacknowledged publication reopened using old expected anchor")
			}
			if _, e := openCompact(f.store, f.trust, [32]byte{}); e == nil {
				t.Fatal("untrusted anchor fallback")
			}
			if _, e := publishCompact(f.store, f.trust, [32]byte{}, genesis, f.gate, f.anchor); e == nil {
				t.Fatal("genesis reset existing durable slots")
			}
		})
	}
	f := newCompactFixture(t, true, 2, 2)
	old := f.pin
	oldCP, e := f.store.read(false)
	if e != nil {
		t.Fatal(e)
	}
	oldAnchor, e := f.store.read(true)
	if e != nil {
		t.Fatal(e)
	}
	g := f.issue(0, 100)
	if _, e := openCompact(f.store, f.trust, old); e == nil {
		t.Fatal("stale anchor after publication")
	}
	if !f.permits(g) {
		t.Fatal("published state could not reopen")
	}
	newCP, e := f.store.read(false)
	if e != nil {
		t.Fatal(e)
	}
	newAnchor, e := f.store.read(true)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.store.write(false, oldCP); e != nil {
		t.Fatal(e)
	}
	if e = f.store.write(true, oldAnchor); e != nil {
		t.Fatal(e)
	}
	if _, e = openCompact(f.store, f.trust, f.pin); e == nil {
		t.Fatal("rollback of both signed durable slots accepted with current independent pin")
	}
	if e = f.store.write(false, newCP); e != nil {
		t.Fatal(e)
	}
	if e = f.store.write(true, newAnchor); e != nil {
		t.Fatal(e)
	}
	if !f.permits(g) {
		t.Fatal("new exact checkpoint could not reopen")
	}
}

func TestSplitCompactModelLongLogicalSequence(t *testing.T) { compactModelSequence(t, 1801) }

// Exercise the exact same transitions beyond the live numeric cap under the
// heavier race instrumentation, without extending bounded run times.
func TestSplitCompactModelShortLogicalSequence(t *testing.T) { compactModelSequence(t, 128) }
func compactModelSequence(t *testing.T, cycles uint64) {
	t.Helper()
	f := newCompactFixture(t, false, 2, 4)
	b := f.issue(0, 1000000)
	var old compactSigned[compactGrant]
	for i := uint64(0); i < cycles; i++ {
		now := f.clock.Body.Time
		g := f.issue(1, now+10)
		f.issue(1, now+20)
		pair := f.withdraw(1)
		f.setClock(now + 20)
		proof, pin := f.sourceProof(pair, i+1, now+20, "expired_allowed")
		if e := f.prune(proof, pin); e != nil {
			t.Fatal(i, e)
		}
		if i == 0 {
			old = g
		}
		if i%100 == 0 && !f.permits(b) {
			t.Fatal("unaffected current owner lost", i)
		}
	}
	state := f.state()
	if state.Revision != 2+4*cycles || len(state.Pending) != 0 || len(state.Owners) != 2 || !f.permits(b) {
		t.Fatal("logical revision or bounded state mismatch", state.Revision)
	}
	if _, e := f.applyGrant(old); e == nil {
		t.Fatal("first expired artifact replayed after thousands of logical events")
	}
	t.Logf("synthetic logical revisions=%d, bounded pending window=%d, retained owners=%d, no elapsed endurance claim", state.Revision, f.trust.Limit, len(state.Owners))
}

// These domains and artifact types exist only in this build-tagged test model.
// They deliberately use uint64 logical revisions independent of LIVE limits.
// No actual ACP receipt format or replay/expiry checker is modified.
const compactDomain = "NBSR synthetic ACP compaction model v1/"

// Separate test-model ceiling sized for every reserved terminal slot, not the
// frozen live wire/body limit. The worst-shaped encoding is tested below.
const compactModelMaxBody = 32768

func compactSigningBytes(domain string, b any) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > compactModelMaxBody {
		return nil, errLiveLab
	}
	return append([]byte(domain), raw...), nil
}

type compactSigned[T any] struct {
	Body      T
	Signature [64]byte
}

func compactSign[T any](domain string, b T, key ed25519.PrivateKey) (compactSigned[T], error) {
	var out compactSigned[T]
	if len(key) != ed25519.PrivateKeySize {
		return out, errLiveLab
	}
	msg, e := compactSigningBytes(compactDomain+domain+"\x00", b)
	if e != nil {
		return out, e
	}
	return compactSigned[T]{b, [64]byte(ed25519.Sign(key, msg))}, nil
}
func compactVerify[T any](domain string, a compactSigned[T], pin [32]byte) bool {
	msg, e := compactSigningBytes(compactDomain+domain+"\x00", a.Body)
	return e == nil && pin != ([32]byte{}) && ed25519.Verify(pin[:], msg, a.Signature[:])
}
func compactHash(v any) [32]byte {
	raw, e := json.Marshal(v)
	if e != nil {
		panic("fixed model encoding")
	}
	return sha256.Sum256(raw)
}
func compactDecode[T any](raw []byte, domain string, pin [32]byte) (compactSigned[T], error) {
	var a compactSigned[T]
	if len(raw) == 0 || len(raw) > compactModelMaxBody || json.Unmarshal(raw, &a) != nil {
		return a, errLiveLab
	}
	canon, e := json.Marshal(a)
	if e != nil || !bytes.Equal(raw, canon) || !compactVerify(domain, a, pin) {
		return a, errLiveLab
	}
	return a, nil
}

type compactTrust struct {
	Install                                [16]byte
	Gateway, Anchor, Issuer, Source, Clock [32]byte
	Owners                                 [][32]byte
	Limit, ActiveLimit                     int
}
type compactClock struct {
	Install        [16]byte
	Sequence, Time uint64
}
type compactGrant struct {
	Install                        [16]byte
	Owner, Previous                [32]byte
	Generation, NotBefore, Expires uint64
	Request                        [16]byte
}
type compactOwner struct {
	Owner, Last, Current, Prior                                [32]byte
	Generation, Issued, Expires, PriorExpires, ReceiptRevision uint64
}
type compactPair struct {
	Install                                                                               [16]byte
	Owner, Prior, Successor                                                               [32]byte
	Generation, IssuedAt, PriorExpires, SuccessorExpires, WithdrawnAt, WithdrawalRevision uint64
}
type compactSourceOutcome struct {
	Install         [16]byte
	PairHash        [32]byte
	CAS, ResolvedAt uint64
	Disposition     string
}
type compactSourceHead struct {
	Install     [16]byte
	Revision    uint64
	OutcomeHash [32]byte
}
type compactWithdrawalProof struct {
	Pair    compactSigned[compactPair]
	Outcome compactSigned[compactSourceOutcome]
	Head    compactSigned[compactSourceHead]
}
type compactState struct {
	Install    [16]byte
	Revision   uint64
	Clock      compactSigned[compactClock]
	ClockPin   [32]byte
	SourceHead compactSigned[compactSourceHead]
	SourcePin  [32]byte
	Owners     []compactOwner
	Pending    []compactSigned[compactPair]
	Active     []compactSigned[compactActivePair] `json:",omitempty"`
	Terminal   []*compactSigned[compactTerminal]  `json:",omitempty"`
}
type compactAnchor struct {
	Install                                   [16]byte
	Revision                                  uint64
	Checkpoint, Previous, ClockPin, SourcePin [32]byte
}

// Memory slots represent deterministic durable-state transitions for the long
// sequence. Small boundary/fault tests instead use real private directories,
// atomic file replacement and directory sync from the existing cold helper.
type compactStore struct {
	checkpoint, anchor []byte
	cpDir, anchorDir   string
	writes             uint64
	fault              int
}

func (s *compactStore) empty() bool {
	if s.cpDir == "" {
		return len(s.checkpoint) == 0 && len(s.anchor) == 0
	}
	if !coldOwnedDir(s.cpDir) || !coldOwnedDir(s.anchorDir) || s.cpDir == s.anchorDir {
		return false
	}
	for _, dir := range []string{s.cpDir, s.anchorDir} {
		if _, e := os.Lstat(filepath.Join(dir, coldCheckpointFile)); !errors.Is(e, os.ErrNotExist) {
			return false
		}
	}
	return true
}
func (s *compactStore) read(anchor bool) ([]byte, error) {
	if s.cpDir != "" {
		dir := s.cpDir
		if anchor {
			dir = s.anchorDir
		}
		return readColdCheckpoint(dir)
	}
	if anchor {
		return append([]byte(nil), s.anchor...), nil
	}
	return append([]byte(nil), s.checkpoint...), nil
}
func (s *compactStore) write(anchor bool, raw []byte) error {
	if len(raw) > compactModelMaxBody {
		return errLiveLab
	}
	if s.cpDir != "" {
		dir := s.cpDir
		if anchor {
			dir = s.anchorDir
		}
		if e := writeColdCheckpoint(dir, raw); e != nil {
			return e
		}
	} else if anchor {
		s.anchor = append([]byte(nil), raw...)
	} else {
		s.checkpoint = append([]byte(nil), raw...)
	}
	s.writes++
	return nil
}
func validCompactTrust(t compactTrust) bool {
	if t.Install == ([16]byte{}) || t.Limit < 1 || t.Limit > 8 || t.ActiveLimit < 0 || t.ActiveLimit > 4 || len(t.Owners) < 2 || len(t.Owners) > 8 {
		return false
	}
	seen := map[[32]byte]bool{}
	for _, k := range [][32]byte{t.Gateway, t.Anchor, t.Issuer, t.Source, t.Clock} {
		if k == ([32]byte{}) || seen[k] {
			return false
		}
		seen[k] = true
	}
	seen = map[[32]byte]bool{}
	for _, o := range t.Owners {
		if o == ([32]byte{}) || seen[o] {
			return false
		}
		seen[o] = true
	}
	return true
}
func compactOwnerIndex(s compactState, id [32]byte) int {
	for i, o := range s.Owners {
		if o.Owner == id {
			return i
		}
	}
	return -1
}
func validCompactPair(p compactPair, t compactTrust) bool {
	return p.Install == t.Install && p.Owner != ([32]byte{}) && p.Prior != ([32]byte{}) && p.Successor != ([32]byte{}) && p.Prior != p.Successor && p.Generation > 1 && p.IssuedAt > 0 && p.PriorExpires > p.IssuedAt && p.SuccessorExpires > p.PriorExpires && p.WithdrawnAt >= p.IssuedAt && p.WithdrawalRevision > 1
}
func validCompactState(s compactState, t compactTrust) bool {
	if !validCompactTrust(t) || s.Install != t.Install || s.Revision == 0 || len(s.Owners) != len(t.Owners) || len(s.Pending) > t.Limit || len(s.Active) > t.ActiveLimit || (t.ActiveLimit == 0 && len(s.Terminal) != 0) || (t.ActiveLimit > 0 && len(s.Terminal) != len(s.Owners)) || s.Clock.Body.Install != t.Install || s.Clock.Body.Time == 0 || s.Clock.Body.Sequence == 0 || compactHash(s.Clock) != s.ClockPin || !compactVerify("clock", s.Clock, t.Clock) {
		return false
	}
	if s.SourceHead.Body.Revision == 0 {
		if s.SourceHead != (compactSigned[compactSourceHead]{}) || s.SourcePin != ([32]byte{}) {
			return false
		}
	} else if s.SourceHead.Body.Install != t.Install || s.SourceHead.Body.OutcomeHash == ([32]byte{}) || compactHash(s.SourceHead) != s.SourcePin || !compactVerify("source-head", s.SourceHead, t.Source) {
		return false
	}
	digests := map[[32]byte][32]byte{}
	pending := map[[32]byte]bool{}
	take := func(d, o [32]byte) bool {
		if d == ([32]byte{}) {
			return true
		}
		if id, ok := digests[d]; ok && id != o {
			return false
		}
		digests[d] = o
		return true
	}
	for i, o := range s.Owners {
		if o.Owner != t.Owners[i] || !take(o.Last, o.Owner) || !take(o.Prior, o.Owner) {
			return false
		}
		if o.Generation == 0 {
			if o.Last != ([32]byte{}) {
				return false
			}
		} else if o.Last == ([32]byte{}) {
			return false
		}
		if o.Current == ([32]byte{}) {
			if o.Prior != ([32]byte{}) || o.Issued != 0 || o.Expires != 0 || o.PriorExpires != 0 || o.ReceiptRevision != 0 {
				return false
			}
		} else {
			if o.Current != o.Last || o.Generation == 0 || o.Issued == 0 || o.Expires <= o.Issued || o.ReceiptRevision == 0 || o.ReceiptRevision > s.Revision {
				return false
			}
			if o.Prior == ([32]byte{}) {
				if o.PriorExpires != 0 {
					return false
				}
			} else if o.Prior == o.Current || o.Generation < 2 || o.PriorExpires <= o.Issued || o.PriorExpires >= o.Expires {
				return false
			}
		}
	}
	for _, a := range s.Pending {
		p := a.Body
		i := compactOwnerIndex(s, p.Owner)
		if i < 0 || pending[p.Owner] || !validCompactPair(p, t) || !compactVerify("gateway-pair", a, t.Gateway) || p.WithdrawalRevision > s.Revision || !take(p.Prior, p.Owner) || !take(p.Successor, p.Owner) {
			return false
		}
		o := s.Owners[i]
		if o.Current != ([32]byte{}) || o.Last != p.Successor || o.Generation != p.Generation {
			return false
		}
		pending[p.Owner] = true
	}
	for i, a := range s.Terminal {
		if a == nil {
			continue
		}
		p := a.Body
		o := s.Owners[i]
		if p.Owner != o.Owner || o.Current != ([32]byte{}) || pending[p.Owner] || o.Last != p.Current || o.Generation != p.Generation ||
			!validCompactTerminal(p, t) || !compactVerify("gateway-reserved-terminal", *a, t.Gateway) || p.Revision > s.Revision || p.RevokedAt > s.Clock.Body.Time ||
			!take(p.Current, p.Owner) || !take(p.Prior, p.Owner) {
			return false
		}
		h := compactOwnerHistory(s, p.Owner)
		if uint64(len(h)) != p.HistoryCount || compactHash(h) != p.HistoryDigest {
			return false
		}
		for _, row := range h {
			if row.Body.Revision >= p.Revision || row.Body.SuccessorExpires >= p.Expires {
				return false
			}
		}
	}
	last := map[[32]byte]compactActivePair{}
	for _, a := range s.Active {
		p := a.Body
		i := compactOwnerIndex(s, p.Owner)
		if i < 0 || !validCompactActivePair(p, t) || !compactVerify("gateway-active-pair", a, t.Gateway) ||
			p.Revision > s.Revision || p.RetiredAt > s.Clock.Body.Time || pending[p.Owner] || !take(p.Prior, p.Owner) || !take(p.Successor, p.Owner) || !take(p.Next, p.Owner) {
			return false
		}
		o := s.Owners[i]
		current := o.Current
		if current == ([32]byte{}) && len(s.Terminal) > i && s.Terminal[i] != nil {
			current = s.Terminal[i].Body.Current
		}
		if current == ([32]byte{}) || p.Generation >= o.Generation || p.Prior == current || p.Successor == current {
			return false
		}
		if prev, ok := last[p.Owner]; ok {
			if p.Generation != prev.Generation+1 || p.Prior != prev.Successor || p.Successor != prev.Next ||
				p.PriorExpires != prev.SuccessorExpires || p.RetiredAt < prev.RetiredAt || p.Revision <= prev.Revision {
				return false
			}
		}
		last[p.Owner] = p
	}
	for owner, p := range last {
		i := compactOwnerIndex(s, owner)
		o := s.Owners[i]
		current, prior, priorExpires := o.Current, o.Prior, o.PriorExpires
		if current == ([32]byte{}) && len(s.Terminal) > i && s.Terminal[i] != nil {
			q := s.Terminal[i].Body
			current, prior, priorExpires = q.Current, q.Prior, q.PriorExpires
		}
		if p.Generation+1 != o.Generation || p.Next != current || p.Successor != prior || p.SuccessorExpires != priorExpires {
			return false
		}
	}
	return true
}
func openCompact(store *compactStore, t compactTrust, expected [32]byte) (compactState, error) {
	var none compactState
	if expected == ([32]byte{}) || !validCompactTrust(t) {
		return none, errLiveLab
	}
	ar, e := store.read(true)
	if e != nil || sha256.Sum256(ar) != expected {
		return none, errLiveLab
	}
	anchor, e := compactDecode[compactAnchor](ar, "anchor", t.Anchor)
	if e != nil {
		return none, e
	}
	a := anchor.Body
	if a.Install != t.Install || a.Revision == 0 || (a.Revision == 1) != (a.Previous == ([32]byte{})) {
		return none, errLiveLab
	}
	cr, e := store.read(false)
	if e != nil || sha256.Sum256(cr) != a.Checkpoint {
		return none, errLiveLab
	}
	cp, e := compactDecode[compactState](cr, "checkpoint", t.Gateway)
	if e != nil {
		return none, e
	}
	s := cp.Body
	if s.Revision != a.Revision || s.ClockPin != a.ClockPin || s.SourcePin != a.SourcePin || !validCompactState(s, t) {
		return none, errLiveLab
	}
	return s, nil
}
func compactClockOK(s compactState, t compactTrust, c compactSigned[compactClock], pin [32]byte) bool {
	return c.Body.Install == t.Install && compactHash(c) == pin && compactVerify("clock", c, t.Clock) && c.Body.Sequence >= s.Clock.Body.Sequence && c.Body.Time >= s.Clock.Body.Time && (c.Body.Sequence != s.Clock.Body.Sequence || pin == s.ClockPin)
}

// Publication is intentionally single-writer only. The external expected pin
// is advanced by the trusted caller *only* after both writes/readback succeed.
// Failure between writes or after anchor write with lost publication ACK is
// fail-closed: the independently retained previous pin cannot open new state.
func publishCompact(store *compactStore, t compactTrust, expected [32]byte, s compactState, gate, anchorKey ed25519.PrivateKey) ([32]byte, error) {
	var none [32]byte
	if len(gate) != ed25519.PrivateKeySize || len(anchorKey) != ed25519.PrivateKeySize || [32]byte(gate.Public().(ed25519.PublicKey)) != t.Gateway || [32]byte(anchorKey.Public().(ed25519.PublicKey)) != t.Anchor || !validCompactState(s, t) {
		return none, errLiveLab
	}
	if expected != none {
		old, e := openCompact(store, t, expected)
		if e != nil || old.Revision == math.MaxUint64 || s.Revision != old.Revision+1 || !compactClockOK(old, t, s.Clock, s.ClockPin) || s.SourceHead.Body.Revision < old.SourceHead.Body.Revision || (s.SourceHead.Body.Revision == old.SourceHead.Body.Revision && s.SourcePin != old.SourcePin) {
			return none, errLiveLab
		}
	} else if s.Revision != 1 || !store.empty() {
		return none, errLiveLab
	}
	cp, e := compactSign("checkpoint", s, gate)
	if e != nil {
		return none, e
	}
	raw, e := json.Marshal(cp)
	if e != nil {
		return none, e
	}
	a, e := compactSign("anchor", compactAnchor{Install: t.Install, Revision: s.Revision, Checkpoint: sha256.Sum256(raw), Previous: expected, ClockPin: s.ClockPin, SourcePin: s.SourcePin}, anchorKey)
	if e != nil {
		return none, e
	}
	ar, e := json.Marshal(a)
	if e != nil {
		return none, e
	}
	if store.fault == 1 {
		return none, errLiveLab
	}
	if e = store.write(false, raw); e != nil {
		return none, e
	}
	if store.fault == 2 {
		return none, errLiveLab
	}
	if e = store.write(true, ar); e != nil {
		return none, e
	}
	if store.fault == 3 {
		return none, errLiveLab
	}
	newPin := sha256.Sum256(ar)
	if _, e = openCompact(store, t, newPin); e != nil {
		return none, e
	}
	return newPin, nil
}
func advanceCompact(s *compactState, c compactSigned[compactClock], pin [32]byte) error {
	next, ok := compactRevisionAdvance(s.Revision, math.MaxUint64, 0, false)
	if !ok {
		return errLiveLab
	}
	s.Revision = next
	s.Clock = c
	s.ClockPin = pin
	return nil
}

// Fixture is a privileged synthetic caller. Keys are independent test roles;
// only signatures/pins and digests are retained. The grant is a mathematical
// signed artifact, not RouteGrant or production enrollment/authorization.
type compactFixture struct {
	t                                      *testing.T
	trust                                  compactTrust
	store                                  *compactStore
	pin                                    [32]byte
	gate, anchor, issuer, source, clockKey ed25519.PrivateKey
	clock                                  compactSigned[compactClock]
	clockPin                               [32]byte
}

func newCompactFixture(t *testing.T, disk bool, owners, limit int) *compactFixture {
	return newCompactFixtureMode(t, disk, owners, limit, 0)
}
func newCompactFixtureMode(t *testing.T, disk bool, owners, limit, activeLimit int) *compactFixture {
	t.Helper()
	f := &compactFixture{t: t, store: &compactStore{}}
	f.trust.Install = randomFixtureID()
	f.trust.Limit, f.trust.ActiveLimit = limit, activeLimit
	key := func() ([32]byte, ed25519.PrivateKey) {
		p, k, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { clear(k) })
		return [32]byte(p), k
	}
	f.trust.Gateway, f.gate = key()
	f.trust.Anchor, f.anchor = key()
	f.trust.Issuer, f.issuer = key()
	f.trust.Source, f.source = key()
	f.trust.Clock, f.clockKey = key()
	for i := 0; i < owners; i++ {
		f.trust.Owners = append(f.trust.Owners, sha256.Sum256([]byte(fmt.Sprintf("compact model owner %d", i))))
	}
	if disk {
		f.store.cpDir = ownedWirepeerTestDir(t)
		f.store.anchorDir = ownedWirepeerTestDir(t)
	}
	f.setClock(10)
	st := compactState{Install: f.trust.Install, Revision: 1, Clock: f.clock, ClockPin: f.clockPin, Owners: make([]compactOwner, owners), Pending: []compactSigned[compactPair]{}}
	if activeLimit > 0 {
		st.Terminal = make([]*compactSigned[compactTerminal], owners)
	}
	for i, id := range f.trust.Owners {
		st.Owners[i].Owner = id
	}
	p, e := publishCompact(f.store, f.trust, [32]byte{}, st, f.gate, f.anchor)
	if e != nil {
		t.Fatal(e)
	}
	f.pin = p
	return f
}
func (f *compactFixture) state() compactState {
	f.t.Helper()
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil {
		f.t.Fatal(e)
	}
	return s
}
func (f *compactFixture) setClock(now uint64) {
	f.t.Helper()
	if f.clock.Body.Sequence == math.MaxUint64 {
		f.t.Fatal("clock sequence overflow")
	}
	c, e := compactSign("clock", compactClock{f.trust.Install, f.clock.Body.Sequence + 1, now}, f.clockKey)
	if e != nil {
		f.t.Fatal(e)
	}
	f.clock = c
	f.clockPin = compactHash(c)
}
func (f *compactFixture) signGrant(b compactGrant) compactSigned[compactGrant] {
	f.t.Helper()
	s, e := compactSign("grant", b, f.issuer)
	if e != nil {
		f.t.Fatal(e)
	}
	return s
}
func (f *compactFixture) makeGrant(index int, expiry uint64) compactSigned[compactGrant] {
	o := f.state().Owners[index]
	q := sha256.Sum256([]byte(fmt.Sprintf("model request %x %d", o.Owner, o.Generation+1)))
	return f.signGrant(compactGrant{Install: f.trust.Install, Owner: o.Owner, Previous: o.Last, Generation: o.Generation + 1, NotBefore: f.clock.Body.Time, Expires: expiry, Request: [16]byte(q[:16])})
}
func (f *compactFixture) issue(index int, expiry uint64) compactSigned[compactGrant] {
	f.t.Helper()
	g := f.makeGrant(index, expiry)
	if _, e := f.applyGrant(g); e != nil {
		f.t.Fatal("issue/renew", index, e)
	}
	return g
}
func (f *compactFixture) commit(s compactState) error {
	p, e := publishCompact(f.store, f.trust, f.pin, s, f.gate, f.anchor)
	if e != nil {
		return e
	}
	f.pin = p
	return nil
}
func (f *compactFixture) applyGrant(g compactSigned[compactGrant]) (uint64, error) {
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || !compactVerify("grant", g, f.trust.Issuer) {
		return 0, errLiveLab
	}
	b := g.Body
	now := f.clock.Body.Time
	i := compactOwnerIndex(s, b.Owner)
	if i < 0 || b.Install != s.Install || b.Request == ([16]byte{}) || b.Generation == 0 || b.NotBefore == 0 || b.NotBefore > now || b.Expires <= now {
		return 0, errLiveLab
	}
	o := &s.Owners[i]
	if len(s.Terminal) > i && s.Terminal[i] != nil {
		return 0, errLiveLab
	}
	digest := compactHash(g)
	if o.Current == digest && o.Generation == b.Generation {
		// Conservative model cache: replay only under the already durable exact
		// clock sample. A newer sample is not silently consumed without a CAS.
		if f.clockPin != s.ClockPin {
			return 0, errLiveLab
		}
		return o.ReceiptRevision, nil
	}
	if o.Generation == math.MaxUint64 || b.Generation != o.Generation+1 || b.Previous != o.Last || digest == o.Last || b.NotBefore != now {
		return 0, errLiveLab
	}
	for _, pair := range s.Pending {
		if pair.Body.Owner == o.Owner {
			return 0, errLiveLab
		}
	}
	if o.Current != ([32]byte{}) {
		if now >= o.Expires || b.Expires <= o.Expires {
			return 0, errLiveLab
		}
		if o.Prior != ([32]byte{}) {
			if len(s.Active) >= f.trust.ActiveLimit || s.Revision == math.MaxUint64 {
				return 0, errLiveLab
			}
			p := compactActivePair{Install: s.Install, Owner: o.Owner, Prior: o.Prior, Successor: o.Current, Next: digest, Generation: o.Generation, PriorExpires: o.PriorExpires, SuccessorExpires: o.Expires, RetiredAt: now, Revision: s.Revision + 1}
			a, e := compactSign("gateway-active-pair", p, f.gate)
			if e != nil || !validCompactActivePair(p, f.trust) {
				return 0, errLiveLab
			}
			s.Active = append(s.Active, a)
		}
		o.Prior, o.PriorExpires = o.Current, o.Expires
	}
	if e = advanceCompact(&s, f.clock, f.clockPin); e != nil {
		return 0, e
	}
	o.Generation, o.Current, o.Last, o.Issued, o.Expires, o.ReceiptRevision = b.Generation, digest, digest, b.NotBefore, b.Expires, s.Revision
	if e = f.commit(s); e != nil {
		return 0, e
	}
	return s.Revision, nil
}
func (f *compactFixture) permits(g compactSigned[compactGrant]) bool {
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || f.clockPin != s.ClockPin || !compactVerify("grant", g, f.trust.Issuer) {
		return false
	}
	b := g.Body
	i := compactOwnerIndex(s, b.Owner)
	if i < 0 {
		return false
	}
	o := s.Owners[i]
	return b.Install == s.Install && o.Current == compactHash(g) && o.Generation == b.Generation && b.NotBefore <= f.clock.Body.Time && f.clock.Body.Time < b.Expires
}
func (f *compactFixture) tryWithdraw(i int) (compactSigned[compactPair], error) {
	var none compactSigned[compactPair]
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || i < 0 || i >= len(s.Owners) || len(s.Pending) >= f.trust.Limit {
		return none, errLiveLab
	}
	o := &s.Owners[i]
	// Ordinary pending-window withdrawal for the legacy model only; the
	// active model uses revokeReserved for independent terminal capacity.
	for _, a := range s.Active {
		if a.Body.Owner == o.Owner {
			return none, errLiveLab
		}
	}
	if o.Current == ([32]byte{}) || o.Prior == ([32]byte{}) || s.Revision == math.MaxUint64 {
		return none, errLiveLab
	}
	p := compactPair{Install: s.Install, Owner: o.Owner, Prior: o.Prior, Successor: o.Current, Generation: o.Generation, IssuedAt: o.Issued, PriorExpires: o.PriorExpires, SuccessorExpires: o.Expires, WithdrawnAt: f.clock.Body.Time, WithdrawalRevision: s.Revision + 1}
	if !validCompactPair(p, f.trust) {
		return none, errLiveLab
	}
	pair, e := compactSign("gateway-pair", p, f.gate)
	if e != nil {
		return none, e
	}
	if e = advanceCompact(&s, f.clock, f.clockPin); e != nil {
		return none, e
	}
	o.Current, o.Prior = [32]byte{}, [32]byte{}
	o.Issued, o.Expires, o.PriorExpires, o.ReceiptRevision = 0, 0, 0, 0
	s.Pending = append(s.Pending, pair)
	if e = f.commit(s); e != nil {
		return none, e
	}
	return pair, nil
}
func (f *compactFixture) withdraw(i int) compactSigned[compactPair] {
	f.t.Helper()
	p, e := f.tryWithdraw(i)
	if e != nil {
		f.t.Fatal("withdraw", i, e)
	}
	return p
}
func (f *compactFixture) sourceProof(pair compactSigned[compactPair], cas, at uint64, disposition string) (compactWithdrawalProof, [32]byte) {
	f.t.Helper()
	o, e := compactSign("source-outcome", compactSourceOutcome{f.trust.Install, compactHash(pair), cas, at, disposition}, f.source)
	if e != nil {
		f.t.Fatal(e)
	}
	head, e := compactSign("source-head", compactSourceHead{f.trust.Install, cas, compactHash(o)}, f.source)
	if e != nil {
		f.t.Fatal(e)
	}
	return compactWithdrawalProof{pair, o, head}, compactHash(head)
}
func (f *compactFixture) prune(proof compactWithdrawalProof, expectedSourcePin [32]byte) error {
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || !compactVerify("gateway-pair", proof.Pair, f.trust.Gateway) || !compactVerify("source-outcome", proof.Outcome, f.trust.Source) || !compactVerify("source-head", proof.Head, f.trust.Source) || compactHash(proof.Head) != expectedSourcePin {
		return errLiveLab
	}
	p, o, h := proof.Pair.Body, proof.Outcome.Body, proof.Head.Body
	now := f.clock.Body.Time
	if !validCompactPair(p, f.trust) || o.Install != s.Install || h.Install != s.Install || o.PairHash != compactHash(proof.Pair) || h.OutcomeHash != compactHash(proof.Outcome) || h.Revision != o.CAS || h.Revision <= s.SourceHead.Body.Revision || o.ResolvedAt < p.WithdrawnAt || o.ResolvedAt > now || now < p.PriorExpires || now < p.SuccessorExpires || (o.Disposition != "terminal" && (o.Disposition != "expired_allowed" || o.ResolvedAt < p.SuccessorExpires)) {
		return errLiveLab
	}
	index := -1
	for i, pair := range s.Pending {
		if pair == proof.Pair {
			index = i
			break
		}
	}
	owner := compactOwnerIndex(s, p.Owner)
	if index < 0 || owner < 0 || s.Owners[owner].Current != ([32]byte{}) || s.Owners[owner].Generation != p.Generation || s.Owners[owner].Last != p.Successor {
		return errLiveLab
	}
	if e = advanceCompact(&s, f.clock, f.clockPin); e != nil {
		return e
	}
	s.SourceHead, s.SourcePin = proof.Head, expectedSourcePin
	s.Pending = append(s.Pending[:index:index], s.Pending[index+1:]...)
	return f.commit(s)
}

// A test-only authority provisions an already high-watermarked signed
// snapshot as the independent expected anchor. No live cap is changed.
func TestSplitCompactModelOverflow(t *testing.T) {
	for _, generation := range []bool{false, true} {
		t.Run(fmt.Sprint(generation), func(t *testing.T) {
			f := newCompactFixture(t, false, 2, 2)
			s := f.state()
			s.Revision = math.MaxUint64
			if generation {
				s.Revision = 2
				s.Owners[0].Generation = math.MaxUint64
				s.Owners[0].Last = sha256.Sum256([]byte("retained final generation"))
			}
			cp, e := compactSign("checkpoint", s, f.gate)
			if e != nil {
				t.Fatal(e)
			}
			raw, _ := json.Marshal(cp)
			a, e := compactSign("anchor", compactAnchor{Install: s.Install, Revision: s.Revision, Checkpoint: sha256.Sum256(raw), Previous: f.pin, ClockPin: s.ClockPin, SourcePin: s.SourcePin}, f.anchor)
			if e != nil {
				t.Fatal(e)
			}
			ar, _ := json.Marshal(a)
			if e = f.store.write(false, raw); e != nil {
				t.Fatal(e)
			}
			if e = f.store.write(true, ar); e != nil {
				t.Fatal(e)
			}
			f.pin = sha256.Sum256(ar)
			before := f.state()
			pin, writes := f.pin, f.store.writes
			if _, e = f.applyGrant(f.makeGrant(0, 100)); e == nil || f.pin != pin || f.store.writes != writes || f.state().Revision != before.Revision {
				t.Fatal("logical or generation overflow advanced usable state")
			}
		})
	}
}
func TestSplitCompactModelActiveHistory(t *testing.T) {
	f := newCompactFixtureMode(t, true, 2, 4, 2)
	sibling := f.issue(0, 1000)
	g1 := f.issue(1, 20)
	f.setClock(11)
	g2 := f.issue(1, 30)
	f.setClock(12)
	g3 := f.issue(1, 40)
	f.setClock(13)
	g4 := f.issue(1, 50)
	s := f.state()
	if len(s.Active) != 2 || !f.permits(g4) || !f.permits(sibling) {
		t.Fatal("two retired pairs or active grants missing")
	}
	old := s.Active[0]
	if old.Body.Prior != compactHash(g1) || old.Body.Successor != compactHash(g2) {
		t.Fatal("wrong retirement")
	}
	deny := func(p compactActiveProof, pin [32]byte) {
		t.Helper()
		writes, checkpoint := f.store.writes, f.pin
		if f.pruneActive(p, pin) == nil || writes != f.store.writes || checkpoint != f.pin {
			t.Fatal("unsafe active prune or mutation")
		}
	}
	f.setClock(14)
	before := f.store.writes
	if _, e := f.applyGrant(f.makeGrant(1, 60)); e == nil || f.store.writes != before {
		t.Fatal("active history bound bypassed")
	}
	f.setClock(29)
	p, pin := f.activeSourceProof(old, 1, 29)
	deny(p, pin) // not yet expired
	future, futurePin := f.activeSourceProof(old, 1, 30)
	deny(future, futurePin) // source timestamp cannot advance the independent clock
	f.setClock(30)
	p, pin = f.activeSourceProof(old, 1, 30)
	bad := p
	bad.Outcome.Signature[0] ^= 1
	deny(bad, pin)
	bad = p
	bad.Head.Signature[0] ^= 1
	deny(bad, pin)
	bad = p
	bad.Pair.Signature[0] ^= 1
	deny(bad, pin)
	badPin := pin
	badPin[0] ^= 1
	deny(p, badPin)
	bad = p
	bad.Outcome.Body.Current = compactHash(sibling)
	deny(bad, pin)
	// Even a correctly signed source outcome for the wrong current owner
	// must not authorize pruning the gateway's exact retired pair.
	wrong := p.Outcome.Body
	wrong.Current = compactHash(sibling)
	wrong.Owner = s.Owners[0].Owner
	ack, e := compactSign("source-active-outcome", wrong, f.source)
	if e != nil {
		t.Fatal(e)
	}
	head, e := compactSign("source-head", compactSourceHead{s.Install, wrong.CAS, compactHash(ack)}, f.source)
	if e != nil {
		t.Fatal(e)
	}
	deny(compactActiveProof{p.Pair, ack, head}, compactHash(head))
	other, otherPin := f.activeSourceProof(s.Active[1], 1, 30)
	deny(other, otherPin)
	if e := f.pruneActive(p, pin); e != nil {
		t.Fatal("expired retired pair", e)
	}
	s = f.state()
	if len(s.Active) != 1 || !f.permits(g4) || !f.permits(sibling) || s.Owners[1].Prior != compactHash(g3) {
		t.Fatal("active owner or predecessor changed")
	}
	writes, revision := f.store.writes, s.Revision
	if got, e := f.applyGrant(g4); e != nil || got != s.Owners[1].ReceiptRevision || f.store.writes != writes || f.state().Revision != revision {
		t.Fatal("exact active retry changed durable state")
	}
	for _, oldGrant := range []compactSigned[compactGrant]{g1, g2, g3} {
		if f.permits(oldGrant) {
			t.Fatal("retired grant authorized")
		}
		if _, e := f.applyGrant(oldGrant); e == nil {
			t.Fatal("retired grant replayed")
		}
	}
	deny(p, pin) // exact old prune replay
	f.setClock(40)
	stillPrior, stillPin := f.activeSourceProof(s.Active[0], 2, 40)
	deny(stillPrior, stillPin) // pair successor is still current predecessor
	g5 := f.issue(1, 60)
	deny(stillPrior, stillPin) // signed source ACK refers to previous current generation
	stale, stalePin := f.activeSourceProof(f.state().Active[0], 1, 40)
	deny(stale, stalePin) // correctly signed but stale source CAS
	fresh, freshPin := f.activeSourceProof(f.state().Active[0], 2, 40)
	if e := f.pruneActive(fresh, freshPin); e != nil || !f.permits(g5) || !f.permits(sibling) {
		t.Fatal("active successor prune", e)
	}
	f.setClock(39)
	deny(fresh, freshPin) // signed clock rollback
}
func TestSplitCompactModelActiveSequence(t *testing.T)     { compactActiveSequence(t, 512) }
func TestSplitCompactModelActiveRaceSequence(t *testing.T) { compactActiveSequence(t, 128) }
func compactActiveSequence(t *testing.T, cycles uint64) {
	f := newCompactFixtureMode(t, false, 2, 4, 2)
	b := f.issue(0, 1000000)
	old := f.issue(1, 35)
	f.setClock(20)
	f.issue(1, 45)
	f.setClock(30)
	f.issue(1, 55)
	var latest compactSigned[compactGrant]
	for i := uint64(0); i < cycles; i++ {
		now := 40 + i*10
		f.setClock(now)
		latest = f.issue(1, now+25)
		s := f.state()
		if len(s.Active) != 2 {
			t.Fatal("history bound", i, len(s.Active))
		}
		f.setClock(now + 5)
		p, pin := f.activeSourceProof(s.Active[0], i+1, now+5)
		if e := f.pruneActive(p, pin); e != nil {
			t.Fatal("active prune", i, e)
		}
		if !f.permits(latest) || !f.permits(b) {
			t.Fatal("current owner lost", i)
		}
	}
	s := f.state()
	if s.Revision != 5+2*cycles || len(s.Active) != 1 || s.Owners[1].Generation != 3+cycles {
		t.Fatal("revision/generation/bound", s.Revision)
	}
	if _, e := f.applyGrant(old); e == nil {
		t.Fatal("initial grant replayed")
	}
	t.Logf("active model logical revisions=%d, continuous generations=%d, history bound=%d; not elapsed endurance", s.Revision, s.Owners[1].Generation, f.trust.ActiveLimit)
}

// The successor becomes a predecessor on retirement; it is not yet safe to
// prune the pair. A further renewal, independent source outcome and trusted
// expiry are required. Overlapping later pairs retain their own commitments.
type compactActivePair struct {
	Install                                                         [16]byte
	Owner, Prior, Successor, Next                                   [32]byte
	Generation, PriorExpires, SuccessorExpires, RetiredAt, Revision uint64
}
type compactActiveOutcome struct {
	Install                     [16]byte
	PairHash, Owner, Current    [32]byte
	Generation, CAS, ResolvedAt uint64
}
type compactActiveProof struct {
	Pair    compactSigned[compactActivePair]
	Outcome compactSigned[compactActiveOutcome]
	Head    compactSigned[compactSourceHead]
}

func validCompactActivePair(p compactActivePair, t compactTrust) bool {
	return p.Install == t.Install && p.Owner != ([32]byte{}) && p.Prior != ([32]byte{}) &&
		p.Successor != ([32]byte{}) && p.Next != ([32]byte{}) && p.Prior != p.Successor && p.Prior != p.Next && p.Successor != p.Next &&
		p.Generation >= 2 && p.Generation < math.MaxUint64 && p.PriorExpires > 0 && p.SuccessorExpires > p.PriorExpires &&
		p.RetiredAt > 0 && p.RetiredAt < p.SuccessorExpires && p.Revision > 1
}
func (f *compactFixture) activeSourceProof(pair compactSigned[compactActivePair], cas, at uint64) (compactActiveProof, [32]byte) {
	f.t.Helper()
	s := f.state()
	i := compactOwnerIndex(s, pair.Body.Owner)
	if i < 0 {
		f.t.Fatal("unknown active source owner")
	}
	o := s.Owners[i]
	out, e := compactSign("source-active-outcome", compactActiveOutcome{Install: s.Install, PairHash: compactHash(pair), Owner: o.Owner, Current: o.Current, Generation: o.Generation, CAS: cas, ResolvedAt: at}, f.source)
	if e != nil {
		f.t.Fatal(e)
	}
	head, e := compactSign("source-head", compactSourceHead{s.Install, cas, compactHash(out)}, f.source)
	if e != nil {
		f.t.Fatal(e)
	}
	return compactActiveProof{pair, out, head}, compactHash(head)
}
func (f *compactFixture) pruneActive(proof compactActiveProof, expectedSourcePin [32]byte) error {
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || !compactVerify("gateway-active-pair", proof.Pair, f.trust.Gateway) ||
		!compactVerify("source-active-outcome", proof.Outcome, f.trust.Source) || !compactVerify("source-head", proof.Head, f.trust.Source) || compactHash(proof.Head) != expectedSourcePin {
		return errLiveLab
	}
	p, a, h := proof.Pair.Body, proof.Outcome.Body, proof.Head.Body
	now := f.clock.Body.Time
	if !validCompactActivePair(p, f.trust) || a.Install != s.Install || h.Install != s.Install || a.Owner != p.Owner || a.PairHash != compactHash(proof.Pair) ||
		h.OutcomeHash != compactHash(proof.Outcome) || h.Revision != a.CAS || h.Revision <= s.SourceHead.Body.Revision ||
		a.ResolvedAt < p.RetiredAt || a.ResolvedAt > now || now < p.SuccessorExpires || now < p.PriorExpires {
		return errLiveLab
	}
	i := compactOwnerIndex(s, p.Owner)
	if i < 0 {
		return errLiveLab
	}
	o := s.Owners[i]
	if o.Current == ([32]byte{}) || o.Current != a.Current || o.Generation != a.Generation || o.Generation <= p.Generation+1 ||
		now >= o.Expires || p.Prior == o.Current || p.Successor == o.Current || p.Prior == o.Prior || p.Successor == o.Prior {
		return errLiveLab
	}
	index := -1
	for j, pair := range s.Active {
		if pair.Body.Owner == p.Owner {
			if pair != proof.Pair {
				return errLiveLab
			}
			index = j
			break
		}
	}
	if index < 0 {
		return errLiveLab
	}
	if e = advanceCompact(&s, f.clock, f.clockPin); e != nil {
		return e
	}
	s.SourceHead, s.SourcePin = proof.Head, expectedSourcePin
	s.Active = append(s.Active[:index:index], s.Active[index+1:]...)
	return f.commit(s)
}

func TestSplitCompactModelActivePublicationFaults(t *testing.T) {
	for _, fault := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(fault), func(t *testing.T) {
			f := newCompactFixtureMode(t, true, 2, 4, 2)
			f.issue(0, 1000)
			f.issue(1, 20)
			f.setClock(11)
			f.issue(1, 30)
			f.setClock(12)
			f.issue(1, 40)
			f.setClock(13)
			f.issue(1, 50)
			s := f.state()
			oldPin, oldWrites := f.pin, f.store.writes
			f.setClock(30)
			p, pin := f.activeSourceProof(s.Active[0], 1, 30)
			f.store.fault = fault
			if e := f.pruneActive(p, pin); e == nil || f.pin != oldPin {
				t.Fatal("failed publication advanced externally held pin")
			}
			got, e := openCompact(f.store, f.trust, oldPin)
			if fault == 1 {
				if e != nil || got.Revision != s.Revision || len(got.Active) != 2 || oldWrites != f.store.writes {
					t.Fatal("pre-write fault changed old state")
				}
				f.store.fault = 0
				if e := f.pruneActive(p, pin); e != nil {
					t.Fatal("safe retry", e)
				}
				if _, e := openCompact(f.store, f.trust, oldPin); e == nil {
					t.Fatal("old pin reopened")
				}
			} else if e == nil {
				t.Fatal("partial / no-ack publication reopened under stale pin")
			}
		})
	}
}
func TestSplitCompactModelTerminalReserve(t *testing.T) {
	for _, target := range []int{0, 1} {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			f := newCompactFixtureMode(t, true, 4, 1, 4)
			f.issue(1-target, 1000)
			f.issue(1-target, 1100)
			f.issue(1-target, 1200)
			sibling := f.issue(1-target, 1300)
			f.issue(2, 20)
			f.issue(2, 30)
			f.withdraw(2)
			other := f.issue(3, 1000)
			first := f.issue(target, 20)
			f.setClock(11)
			f.issue(target, 30)
			f.setClock(12)
			f.issue(target, 40)
			f.setClock(13)
			latest := f.issue(target, 50)
			before := f.state()
			if len(before.Pending) != 1 || len(before.Active) != 4 {
				t.Fatal("both history windows not full")
			}
			receipt, e := f.revokeReserved(target)
			if e != nil {
				t.Fatal("revocation blocked by history", e)
			}
			after := f.state()
			if after.Revision != before.Revision+1 || len(after.Pending) != 1 || len(after.Active) != 4 || after.Owners[target].Current != ([32]byte{}) || after.Owners[target].Last != compactHash(latest) || after.Owners[target].Generation != 4 || f.permits(latest) || !f.permits(sibling) || !f.permits(other) {
				t.Fatal("selective revocation invariant")
			}
			writes := f.store.writes
			retry, e := f.revokeReserved(target)
			if e != nil || retry != receipt || f.store.writes != writes {
				t.Fatal("revoke retry mutated state", e)
			}
			for _, g := range []compactSigned[compactGrant]{first, latest, f.makeGrant(target, 80)} {
				if _, e := f.applyGrant(g); e == nil || f.store.writes != writes {
					t.Fatal("revoked or new grant admitted before authenticated cleanup")
				}
			}
			// A second owner can be revoked even with BOTH history windows
			// full and the first owner's independent terminal slot occupied.
			second, e := f.revokeReserved(3)
			if e != nil || f.permits(other) || !f.permits(sibling) {
				t.Fatal("second terminal slot or sibling", e)
			}
			f.setClock(49)
			p, pin := f.terminalSourceProof(receipt, 1, 49)
			if f.pruneReserved(p, pin) == nil {
				t.Fatal("early terminal cleanup")
			}
			f.setClock(50)
			p, pin = f.terminalSourceProof(receipt, 1, 50)
			deny := func(q compactTerminalProof, h [32]byte) {
				t.Helper()
				w := f.store.writes
				v := f.pin
				if f.pruneReserved(q, h) == nil || f.store.writes != w || f.pin != v {
					t.Fatal("invalid terminal proof mutated")
				}
			}
			bad := p
			bad.Receipt = second
			deny(bad, pin)
			bad = p
			bad.Outcome.Signature[0] ^= 1
			deny(bad, pin)
			bad = p
			bad.Head.Signature[0] ^= 1
			deny(bad, pin)
			wrong := pin
			wrong[0] ^= 1
			deny(p, wrong)
			foreign, e := compactSign("source-reserved-terminal", compactSourceOutcome{f.trust.Install, compactHash(second), 1, 50, "terminal"}, f.source)
			if e != nil {
				t.Fatal(e)
			}
			head, e := compactSign("source-head", compactSourceHead{f.trust.Install, 1, compactHash(foreign)}, f.source)
			if e != nil {
				t.Fatal(e)
			}
			deny(compactTerminalProof{receipt, foreign, head}, compactHash(head))
			if e := f.pruneReserved(p, pin); e != nil {
				t.Fatal("exact terminal cleanup", e)
			}
			s := f.state()
			if len(s.Active) != 2 || len(s.Pending) != 1 || s.Pending[0] != before.Pending[0] || compactHash(compactOwnerHistory(s, s.Owners[1-target].Owner)) != compactHash(compactOwnerHistory(before, before.Owners[1-target].Owner)) || s.Terminal[target] != nil || s.Terminal[3] == nil || !f.permits(sibling) || s.Owners[target].Last != compactHash(latest) {
				t.Fatal("selective cleanup erased sibling or highwater")
			}
			deny(p, pin)
			if _, e := f.applyGrant(latest); e == nil {
				t.Fatal("revoked generation restored")
			}
			fresh := f.issue(target, 80)
			if !f.permits(fresh) || !f.permits(sibling) || f.permits(other) {
				t.Fatal("fresh owner or sibling not isolated")
			}
		})
	}
}
func TestSplitCompactModelTerminalFaults(t *testing.T) {
	for _, fault := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(fault), func(t *testing.T) {
			f := newCompactFixtureMode(t, true, 2, 1, 1)
			b := f.issue(0, 1000)
			f.issue(1, 20)
			f.issue(1, 30)
			g := f.issue(1, 40)
			pin, writes := f.pin, f.store.writes
			f.store.fault = fault
			if _, e := f.revokeReserved(1); e == nil || f.pin != pin {
				t.Fatal("failed revoke acknowledged")
			}
			_, e := openCompact(f.store, f.trust, pin)
			if fault == 1 {
				if e != nil || f.store.writes != writes || !f.permits(g) {
					t.Fatal("pre-write failure changed state")
				}
				f.store.fault = 0
				if _, e := f.revokeReserved(1); e != nil || f.permits(g) || !f.permits(b) {
					t.Fatal("safe retry", e)
				}
			} else if e == nil {
				t.Fatal("partial terminal publication reopened under old anchor")
			}
		})
	}
}
func TestSplitCompactModelTerminalByteReserve(t *testing.T) {
	n := compactMaximumCheckpointBytes()
	if n > compactModelMaxBody {
		t.Fatal("worst-case reserved model checkpoint exceeds bound", n)
	}
	t.Logf("worst-shaped model checkpoint=%d bytes, model ceiling=%d bytes (not live wire limit)", n, compactModelMaxBody)
}

type compactTerminal struct {
	Install                                                              [16]byte
	Owner, Current, Prior, HistoryDigest                                 [32]byte
	Generation, Expires, PriorExpires, RevokedAt, Revision, HistoryCount uint64
}
type compactTerminalProof struct {
	Receipt compactSigned[compactTerminal]
	Outcome compactSigned[compactSourceOutcome]
	Head    compactSigned[compactSourceHead]
}

func compactOwnerHistory(s compactState, owner [32]byte) []compactSigned[compactActivePair] {
	h := make([]compactSigned[compactActivePair], 0)
	for _, a := range s.Active {
		if a.Body.Owner == owner {
			h = append(h, a)
		}
	}
	return h
}
func validCompactTerminal(p compactTerminal, t compactTrust) bool {
	return p.Install == t.Install && p.Owner != ([32]byte{}) && p.Current != ([32]byte{}) && p.Current != p.Prior && p.HistoryDigest != ([32]byte{}) && p.Generation > 0 && p.Expires > 0 && p.RevokedAt > 0 && p.Revision > 1 && p.HistoryCount <= uint64(t.ActiveLimit) &&
		((p.Prior == ([32]byte{}) && p.PriorExpires == 0 && p.HistoryCount == 0) || (p.Prior != ([32]byte{}) && p.Generation >= 2 && p.PriorExpires > 0 && p.PriorExpires < p.Expires))
}
func (f *compactFixture) revokeReserved(i int) (compactSigned[compactTerminal], error) {
	var none compactSigned[compactTerminal]
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || i < 0 || i >= len(s.Terminal) {
		return none, errLiveLab
	}
	if a := s.Terminal[i]; a != nil {
		if f.clockPin != s.ClockPin {
			return none, errLiveLab
		}
		return *a, nil
	}
	o := &s.Owners[i]
	if o.Current == ([32]byte{}) || s.Revision == math.MaxUint64 {
		return none, errLiveLab
	}
	h := compactOwnerHistory(s, o.Owner)
	p := compactTerminal{Install: s.Install, Owner: o.Owner, Current: o.Current, Prior: o.Prior, HistoryDigest: compactHash(h), Generation: o.Generation, Expires: o.Expires, PriorExpires: o.PriorExpires, RevokedAt: f.clock.Body.Time, Revision: s.Revision + 1, HistoryCount: uint64(len(h))}
	if !validCompactTerminal(p, f.trust) {
		return none, errLiveLab
	}
	a, e := compactSign("gateway-reserved-terminal", p, f.gate)
	if e != nil {
		return none, e
	}
	if e = advanceCompact(&s, f.clock, f.clockPin); e != nil {
		return none, e
	}
	o.Current, o.Prior = [32]byte{}, [32]byte{}
	o.Issued, o.Expires, o.PriorExpires, o.ReceiptRevision = 0, 0, 0, 0
	s.Terminal[i] = &a
	if e = f.commit(s); e != nil {
		return none, e
	}
	return a, nil
}
func (f *compactFixture) terminalSourceProof(a compactSigned[compactTerminal], cas, at uint64) (compactTerminalProof, [32]byte) {
	f.t.Helper()
	o, e := compactSign("source-reserved-terminal", compactSourceOutcome{f.trust.Install, compactHash(a), cas, at, "terminal"}, f.source)
	if e != nil {
		f.t.Fatal(e)
	}
	h, e := compactSign("source-head", compactSourceHead{f.trust.Install, cas, compactHash(o)}, f.source)
	if e != nil {
		f.t.Fatal(e)
	}
	return compactTerminalProof{a, o, h}, compactHash(h)
}
func (f *compactFixture) pruneReserved(proof compactTerminalProof, expectedSourcePin [32]byte) error {
	s, e := openCompact(f.store, f.trust, f.pin)
	if e != nil || !compactClockOK(s, f.trust, f.clock, f.clockPin) || !compactVerify("gateway-reserved-terminal", proof.Receipt, f.trust.Gateway) ||
		!compactVerify("source-reserved-terminal", proof.Outcome, f.trust.Source) || !compactVerify("source-head", proof.Head, f.trust.Source) || compactHash(proof.Head) != expectedSourcePin {
		return errLiveLab
	}
	p, o, h := proof.Receipt.Body, proof.Outcome.Body, proof.Head.Body
	now := f.clock.Body.Time
	i := compactOwnerIndex(s, p.Owner)
	if i < 0 || i >= len(s.Terminal) || s.Terminal[i] == nil || *s.Terminal[i] != proof.Receipt || !validCompactTerminal(p, f.trust) ||
		o.Install != s.Install || h.Install != s.Install || o.PairHash != compactHash(proof.Receipt) || h.OutcomeHash != compactHash(proof.Outcome) || h.Revision != o.CAS || h.Revision <= s.SourceHead.Body.Revision ||
		o.Disposition != "terminal" || o.ResolvedAt < p.RevokedAt || o.ResolvedAt > now || now < p.Expires || now < p.PriorExpires {
		return errLiveLab
	}
	// The signed checkpoint already validated the exact complete retained
	// owner history and every older deadline against the terminal expiry.
	// Retire only that owner's records atomically, leaving its watermark.
	if e = advanceCompact(&s, f.clock, f.clockPin); e != nil {
		return e
	}
	s.SourceHead, s.SourcePin = proof.Head, expectedSourcePin
	kept := make([]compactSigned[compactActivePair], 0, len(s.Active))
	for _, a := range s.Active {
		if a.Body.Owner != p.Owner {
			kept = append(kept, a)
		}
	}
	s.Active = kept
	s.Terminal[i] = nil
	return f.commit(s)
}

// Upper-bound the encoded checkpoint at the shape limits independent of
// semantic validity: every byte/uint has maximum decimal length, every
// nullable slot present, and all history collections at their separate caps.
func compactMaximumCheckpointBytes() int {
	var id [32]byte
	var inst [16]byte
	var sig [64]byte
	for i := range id {
		id[i] = 255
	}
	for i := range inst {
		inst[i] = 255
	}
	for i := range sig {
		sig[i] = 255
	}
	u := uint64(math.MaxUint64)
	s := compactState{Install: inst, Revision: u, Clock: compactSigned[compactClock]{compactClock{inst, u, u}, sig}, ClockPin: id, SourceHead: compactSigned[compactSourceHead]{compactSourceHead{inst, u, id}, sig}, SourcePin: id}
	for i := 0; i < 8; i++ {
		s.Owners = append(s.Owners, compactOwner{id, id, id, id, u, u, u, u, u})
		s.Pending = append(s.Pending, compactSigned[compactPair]{compactPair{inst, id, id, id, u, u, u, u, u, u}, sig})
		a := compactSigned[compactTerminal]{compactTerminal{inst, id, id, id, id, u, u, u, u, u, u}, sig}
		s.Terminal = append(s.Terminal, &a)
	}
	for i := 0; i < 4; i++ {
		s.Active = append(s.Active, compactSigned[compactActivePair]{compactActivePair{inst, id, id, id, id, u, u, u, u, u}, sig})
	}
	b, e := json.Marshal(compactSigned[compactState]{s, sig})
	if e != nil {
		panic("fixed model encoding")
	}
	return len(b)
}

func TestSplitCompactModelTerminalAllSlots(t *testing.T) {
	f := newCompactFixtureMode(t, true, 8, 8, 1)
	grants := make([]compactSigned[compactGrant], 8)
	for i := range grants {
		grants[i] = f.issue(i, 100)
	}
	for i := range grants {
		if _, e := f.revokeReserved(i); e != nil {
			t.Fatal("reserved slot failed", i, e)
		}
		for j, g := range grants {
			if f.permits(g) != (j > i) {
				t.Fatal("nonselective result", i, j)
			}
		}
	}
	s := f.state()
	for i, a := range s.Terminal {
		if a == nil || a.Body.Owner != s.Owners[i].Owner {
			t.Fatal("missing independent slot", i)
		}
	}
	raw, e := f.store.read(false)
	if e != nil || len(raw) > compactModelMaxBody {
		t.Fatal("full reserve byte bound", e)
	}
	t.Logf("8/8 terminal slots committed; checkpoint=%d bytes", len(raw))
	f.setClock(100)
	a, pin := f.terminalSourceProof(*s.Terminal[0], 1, 100)
	if e := f.pruneReserved(a, pin); e != nil {
		t.Fatal(e)
	}
	s = f.state()
	if s.Terminal[0] != nil {
		t.Fatal("cleanup did not release selected slot")
	}
	for i := 1; i < 8; i++ {
		if s.Terminal[i] == nil {
			t.Fatal("unrelated slot erased", i)
		}
	}
}
