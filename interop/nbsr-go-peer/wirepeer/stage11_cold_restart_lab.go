//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// Isolated cold-restart profile: authenticated ordered checkpoint, separately
// retained expected pin, and a fresh boot challenge. No route is restored
// from disk. The frozen protocol and normal/renewable fixtures are unchanged.
import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"
)

const coldCheckpointFile = "checkpoint.json"
const coldCheckpointDomain = "NBSR isolated gateway cold checkpoint v1\x00"
const coldCheckpointMaxBytes = 1 << 20
const coldMaxDigests = splitMultiMaxRevisions * splitMultiMaxDevices

type coldRestartPin struct {
	Installation                                [16]byte
	Operator, ReceiptPin, Issuer, Policy, Scope [32]byte
	Revision                                    uint64
	Snapshot, Checkpoint                        [32]byte
	Renewable                                   bool `json:",omitempty"`
}
type coldCheckpointBody struct {
	Installation                                [16]byte
	Operator, ReceiptPin, Issuer, Policy, Scope [32]byte
	Revision                                    uint64
	Snapshot                                    [32]byte
	Retired, Current                            []string
	Renewable                                   bool                   `json:",omitempty"`
	Renewals                                    []acpSuccessorDecision `json:",omitempty"`
	RenewalPins                                 []coldRenewalPin       `json:",omitempty"`
}
type coldCheckpoint struct {
	Body      coldCheckpointBody
	Signature [64]byte
}
type coldAdmission struct {
	Owner, Leaf, Proof, Digest [32]byte
	Expires                    int64
}
type coldRenewalPin struct {
	Admission  coldAdmission
	Generation uint64
}
type coldJournal struct {
	renewable          bool
	renewals           []acpSuccessorDecision
	dir                string
	issuer, policy     [32]byte
	pin                coldRestartPin
	recovered, invalid bool
	bootUnix           int64
	challenge          [16]byte
	prepared           map[[32]byte]coldAdmission
	bootWithdrawn      map[[32]byte]bool
}

func coldScopeDigest(s ingressRouteScope) [32]byte {
	v := struct {
		Names [6]string
		Port  uint64
	}{[6]string{s.sourceOperator, s.sourceEdge, s.destinationOperator, s.destinationEdge, s.service, s.issuerKID}, s.port}
	raw, _ := json.Marshal(v)
	return sha256.Sum256(raw)
}
func coldOwnedDir(dir string) bool {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return false
	}
	st, e := os.Lstat(dir)
	return e == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 && (runtime.GOOS == "windows" || st.Mode().Perm() == 0700)
}
func (g *liveLabGate) coldConfigurationOK(dir string) bool {
	return g.capacity >= 2 && g.capacity <= splitMultiMaxDevices && g.commissioned != nil &&
		g.installation != ([16]byte{}) && len(g.operator) == ed25519.PublicKeySize && len(g.withdrawalSigner) == ed25519.PrivateKeySize &&
		!bytes.Equal(g.operator, g.withdrawalSigner.Public().(ed25519.PublicKey)) &&
		dir != g.floor && coldOwnedDir(dir) && coldOwnedDir(g.floor)
}
func (g *liveLabGate) enableColdJournal(dir string, issuer, policy [32]byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.renewal != nil || !g.coldConfigurationOK(dir) || g.cold != nil || g.revision != 0 || len(g.pins) != 0 || issuer == ([32]byte{}) || policy == ([32]byte{}) || issuer == [32]byte(g.operator) || issuer == [32]byte(g.withdrawalSigner.Public().(ed25519.PublicKey)) {
		return errLiveLab
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		return errLiveLab
	}
	g.cold = &coldJournal{dir: dir, issuer: issuer, policy: policy}
	return nil
}
func coldPinFor(b coldCheckpointBody, raw []byte) coldRestartPin {
	return coldRestartPin{Installation: b.Installation, Operator: b.Operator, ReceiptPin: b.ReceiptPin, Issuer: b.Issuer, Policy: b.Policy, Scope: b.Scope, Revision: b.Revision, Snapshot: b.Snapshot, Checkpoint: sha256.Sum256(raw), Renewable: b.Renewable}
}
func coldSigningBytes(b coldCheckpointBody) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > coldCheckpointMaxBytes {
		return nil, errLiveLab
	}
	return append([]byte(coldCheckpointDomain), raw...), nil
}
func coldDigests(values map[[32]byte]bool) []string {
	out := make([]string, 0, len(values))
	for d, present := range values {
		if present {
			out = append(out, hex.EncodeToString(d[:]))
		}
	}
	sort.Strings(out)
	return out
}
func coldDecodeDigests(rows []string, out map[[32]byte]bool, limit int) error {
	if len(rows) > limit {
		return errLiveLab
	}
	last := ""
	for _, row := range rows {
		d, e := hex.DecodeString(row)
		if e != nil || len(d) != 32 || row != hex.EncodeToString(d) || row <= last || [32]byte(d) == ([32]byte{}) || out[[32]byte(d)] {
			return errLiveLab
		}
		out[[32]byte(d)] = true
		last = row
	}
	return nil
}
func writeColdCheckpoint(dir string, raw []byte) error {
	if !coldOwnedDir(dir) || len(raw) == 0 || len(raw) > coldCheckpointMaxBytes {
		return errLiveLab
	}
	f, e := os.CreateTemp(dir, ".checkpoint-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	n, werr := f.Write(raw)
	if n != len(raw) && werr == nil {
		werr = io.ErrShortWrite
	}
	if e = errors.Join(werr, f.Sync(), f.Close()); e != nil {
		return e
	}
	if e = os.Rename(name, filepath.Join(dir, coldCheckpointFile)); e != nil {
		return e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return e
		}
		return errors.Join(d.Sync(), d.Close())
	}
	return nil
}
func readColdCheckpoint(dir string) ([]byte, error) {
	path := filepath.Join(dir, coldCheckpointFile)
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > coldCheckpointMaxBytes || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		return nil, errLiveLab
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return nil, errLiveLab
	}
	raw, e := io.ReadAll(io.LimitReader(f, coldCheckpointMaxBytes+1))
	if e != nil || len(raw) > coldCheckpointMaxBytes {
		return nil, errLiveLab
	}
	return raw, nil
}

// Called with the gateway lock after the existing floor marker was synced,
// before exposing the new routing state. If this cannot commit, the opted-in
// fixture becomes fail-closed. A mismatch after a crash prevents reopening.
func (g *liveLabGate) saveColdLocked(next map[[32]byte]liveBinding, seen map[[32]byte]bool) error {
	if g.cold == nil {
		return nil
	}
	rev, sum, e := readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if e != nil || rev != g.revision || sum != g.checksum || sum == ([32]byte{}) {
		return errLiveLab
	}
	current := make(map[[32]byte]bool, len(next))
	retired := make(map[[32]byte]bool, len(g.retired)+len(g.pins))
	for d, p := range g.retired {
		if p {
			retired[d] = true
		}
	}
	for _, p := range g.pins {
		if !seen[p.Digest] {
			retired[p.Digest] = true
		}
	}
	for _, p := range next {
		if retired[p.Digest] {
			return errLiveLab
		}
		current[p.Digest] = true
	}
	if len(current)+len(retired) > coldMaxDigests {
		return errLiveLab
	}
	body := coldCheckpointBody{Installation: g.installation, Operator: [32]byte(g.operator), ReceiptPin: [32]byte(g.withdrawalSigner.Public().(ed25519.PublicKey)), Issuer: g.cold.issuer, Policy: g.cold.policy, Scope: coldScopeDigest(g.routeScope()), Revision: rev, Snapshot: sum, Retired: coldDigests(retired), Current: coldDigests(current)}
	if g.cold.renewable {
		body.Renewable = true
		body.Renewals = append([]acpSuccessorDecision(nil), g.cold.renewals...)
		if pending := g.acpSuccessorPending; pending != nil {
			old, ok := g.pins[pending.Request.Device]
			successor, found := next[pending.Request.Device]
			if !ok || !found || old.ACPOwner == nil || successor.ACPOwner == nil || *old.ACPOwner != pending.Owner || *successor.ACPOwner != pending.Owner ||
				old.Proof != pending.Request.Proof || successor.Proof != pending.Request.Proof || old.Digest != pending.Request.Previous ||
				successor.Digest != pending.Successor || successor.Expires != pending.Deadline || pending.Revision != rev {
				return errLiveLab
			}
			body.Renewals = append(body.Renewals, *pending)
		}
		for leaf, b := range next {
			pin, ok := coldAdmissionFor(b)
			if !ok {
				return errLiveLab
			}
			generation := uint64(1)
			for _, d := range body.Renewals {
				if d.Owner == pin.Owner {
					generation = d.Generation
				}
			}
			if old, ok := g.pins[leaf]; ok && old.Digest != b.Digest && (g.acpSuccessorPending == nil || g.acpSuccessorPending.Successor != b.Digest) {
				return errLiveLab
			}
			body.RenewalPins = append(body.RenewalPins, coldRenewalPin{Admission: pin, Generation: generation})
		}
		sort.Slice(body.RenewalPins, func(i, j int) bool {
			return bytes.Compare(body.RenewalPins[i].Admission.Owner[:], body.RenewalPins[j].Admission.Owner[:]) < 0
		})
	}
	if validateColdRenewalCheckpoint(body, g.capacity, g.routeScope().service) != nil {
		return errLiveLab
	}
	msg, e := coldSigningBytes(body)
	if e != nil {
		return e
	}
	raw, e := json.Marshal(coldCheckpoint{Body: body, Signature: [64]byte(ed25519.Sign(g.withdrawalSigner, msg))})
	if e != nil || len(raw) > coldCheckpointMaxBytes {
		return errLiveLab
	}
	if e = writeColdCheckpoint(g.cold.dir, raw); e != nil {
		return e
	}
	g.cold.pin = coldPinFor(body, raw)
	g.cold.renewals = append([]acpSuccessorDecision(nil), body.Renewals...)
	return nil
}
func (g *liveLabGate) failColdLocked() {
	if g.cold == nil {
		return
	}
	g.cold.invalid = true
	g.cold.prepared = nil
	g.pins = nil
	g.expiry = time.Time{}
	for d, set := range g.active {
		for cancel := range set {
			(*cancel)()
		}
		delete(g.active, d)
	}
}
func (g *liveLabGate) coldPin() (coldRestartPin, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cold == nil || g.cold.invalid || g.cold.pin.Revision == 0 || g.cold.pin.Revision != g.revision {
		return coldRestartPin{}, errLiveLab
	}
	return g.cold.pin, nil
}

// Open only with an independently retained pin (never derive it from the
// checkpoint file). All prior current/retired digests become retired; no
// pins, leases, credentials, or traffic permissions are resurrected.
func (g *liveLabGate) restoreColdJournal(dir string, expected coldRestartPin) (result error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cold == nil && g.revision == 0 && len(g.pins) == 0 {
		// Explicit failed recovery poisons this new instance. A caller cannot
		// ignore the error and fall back to an unanchored ordinary gateway.
		defer func() {
			if result != nil {
				g.cold = &coldJournal{invalid: true}
				g.failColdLocked()
			}
		}()
	}
	if g.renewal != nil || !g.coldConfigurationOK(dir) || g.cold != nil || g.revision != 0 || len(g.pins) != 0 ||
		expected.Installation != g.installation || expected.Operator != [32]byte(g.operator) ||
		expected.ReceiptPin != [32]byte(g.withdrawalSigner.Public().(ed25519.PublicKey)) ||
		expected.Scope != coldScopeDigest(g.routeScope()) || expected.Issuer == ([32]byte{}) || expected.Policy == ([32]byte{}) || expected.Issuer == expected.Operator || expected.Issuer == expected.ReceiptPin ||
		expected.Revision == 0 || expected.Revision > splitMultiMaxRevisions || expected.Snapshot == ([32]byte{}) || expected.Checkpoint == ([32]byte{}) {
		return errLiveLab
	}
	rev, sum, e := readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if e != nil || rev != expected.Revision || sum != expected.Snapshot {
		return errLiveLab
	}
	raw, e := readColdCheckpoint(dir)
	if e != nil || sha256.Sum256(raw) != expected.Checkpoint {
		return errLiveLab
	}
	var cp coldCheckpoint
	if json.Unmarshal(raw, &cp) != nil {
		return errLiveLab
	}
	canonical, e := json.Marshal(cp)
	if e != nil || !bytes.Equal(raw, canonical) || coldPinFor(cp.Body, raw) != expected {
		return errLiveLab
	}
	msg, e := coldSigningBytes(cp.Body)
	if e != nil || !ed25519.Verify(expected.ReceiptPin[:], msg, cp.Signature[:]) {
		return errLiveLab
	}
	if validateColdRenewalCheckpoint(cp.Body, g.capacity, g.routeScope().service) != nil || len(cp.Body.Retired)+len(cp.Body.Current) > coldMaxDigests {
		return errLiveLab
	}
	retired := make(map[[32]byte]bool, len(cp.Body.Retired)+len(cp.Body.Current))
	if coldDecodeDigests(cp.Body.Retired, retired, coldMaxDigests) != nil || coldDecodeDigests(cp.Body.Current, retired, g.capacity) != nil {
		return errLiveLab
	}
	// Do not accept a changed floor while restoring an exact checkpoint.
	rev, sum, e = readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if e != nil || rev != expected.Revision || sum != expected.Snapshot {
		return errLiveLab
	}
	challenge := randomFixtureID()
	if challenge == ([16]byte{}) {
		return errLiveLab
	}
	g.revision, g.checksum, g.retired = rev, sum, retired
	g.cold = &coldJournal{dir: dir, issuer: expected.Issuer, policy: expected.Policy, pin: expected, recovered: true, renewable: expected.Renewable, renewals: append([]acpSuccessorDecision(nil), cp.Body.Renewals...), bootUnix: time.Now().Unix(), challenge: challenge, prepared: make(map[[32]byte]coldAdmission, g.capacity)}
	return nil
}
func (g *liveLabGate) coldRecoveryChallenge() [16]byte {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cold == nil || !g.cold.recovered || g.cold.invalid {
		return [16]byte{}
	}
	return g.cold.challenge
}
func coldAdmissionFor(b liveBinding) (coldAdmission, bool) {
	if b.ACPOwner == nil || *b.ACPOwner == ([32]byte{}) || len(b.Leaf) == 0 {
		return coldAdmission{}, false
	}
	return coldAdmission{Owner: *b.ACPOwner, Leaf: sha256.Sum256(b.Leaf), Proof: b.Proof, Digest: b.Digest, Expires: b.Expires}, true
}

// A private synthetic source freshness decision, separate from the frozen
// RouteGrant. The independently pinned grant issuer must sign the exact
// boot challenge and next revision, in addition to the actual fresh grant.
const coldFreshDomain = "NBSR isolated cold grant freshness v1\x00"

type coldFreshAdmissionProof struct {
	Installation, Challenge [16]byte
	Revision                uint64
	BootUnix                int64
	Candidate               coldAdmission
}

func coldFreshSigningBytes(p coldFreshAdmissionProof) ([]byte, error) {
	return renewalLabSigningBytes(coldFreshDomain, p)
}
func (g *liveLabGate) coldAdmissionProofLocked(b liveBinding) (coldFreshAdmissionProof, error) {
	if g.cold == nil || !g.cold.recovered || g.cold.invalid || g.cold.renewable || g.revision >= splitMultiMaxRevisions {
		return coldFreshAdmissionProof{}, errLiveLab
	}
	candidate, ok := coldAdmissionFor(b)
	if !ok {
		return coldFreshAdmissionProof{}, errLiveLab
	}
	return coldFreshAdmissionProof{Installation: g.installation, Challenge: g.cold.challenge, Revision: g.revision + 1, BootUnix: g.cold.bootUnix, Candidate: candidate}, nil
}
func (g *liveLabGate) coldAdmissionProof(b liveBinding) (coldFreshAdmissionProof, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.coldAdmissionProofLocked(b)
}
func (g *liveLabGate) prepareColdAdmission(b liveBinding, wire, sourceSignature []byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cold == nil || !g.cold.recovered || g.cold.invalid || g.cold.renewable || len(g.cold.prepared) >= g.capacity || g.retired[b.Digest] || g.cold.prepared[b.Digest] != (coldAdmission{}) {
		return errLiveLab
	}
	candidate, ok := coldAdmissionFor(b)
	now := time.Now()
	if !ok || now.Unix() <= g.cold.bootUnix {
		return errLiveLab
	}
	grant, e := verifyACPCandidate(wire, g.cold.issuer[:], g.routeScope(), g.cold.policy, b.Proof, now)
	if e != nil || grant.Digest != b.Digest || int64(grant.ExpiresAt) != b.Expires || int64(grant.NotBefore) <= g.cold.bootUnix {
		return errLiveLab
	}
	proof, e := g.coldAdmissionProofLocked(b)
	if e != nil {
		return e
	}
	msg, e := coldFreshSigningBytes(proof)
	if e != nil || !ed25519.Verify(g.cold.issuer[:], msg, sourceSignature) {
		return errLiveLab
	}
	g.cold.prepared[b.Digest] = candidate
	return nil
}
func (g *liveLabGate) checkColdApplyLocked(s liveSnapshot, next map[[32]byte]liveBinding) error {
	if g.cold == nil || !g.cold.recovered {
		if s.Recovery != nil || (g.cold != nil && g.cold.invalid) {
			return errLiveLab
		}
		return nil
	}
	if g.cold.invalid || g.cold.renewable || s.Recovery == nil || *s.Recovery != g.cold.challenge || s.Revision <= g.revision {
		return errLiveLab
	}
	for leaf, b := range next {
		if old, ok := g.pins[leaf]; ok && old.Digest == b.Digest {
			continue
		}
		candidate, ok := coldAdmissionFor(b)
		if !ok || g.cold.prepared[b.Digest] != candidate {
			return errLiveLab
		}
	}
	return nil
}
func (g *liveLabGate) consumeColdAdmissionsLocked() {
	if g.cold == nil || !g.cold.recovered {
		return
	}
	// Every source proof binds the exact next revision. Unused
	// candidates must be re-confirmed for a subsequent signed snapshot.
	clear(g.cold.prepared)
}

// Explicit joined ACP renewable checkpointing only. The recovered renewable
// checkpoint is quarantine-only until complete independently proven lineage
// recovery is implemented; no fallback to the non-renewable boot receipt.
func (g *liveLabGate) enableRenewableColdJournal(dir string, issuer, policy [32]byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.coldConfigurationOK(dir) || g.renewal == nil || g.renewal.acpRenewal == nil || g.cold != nil || g.revision != 0 || len(g.pins) != 0 ||
		issuer == ([32]byte{}) || policy == ([32]byte{}) || issuer == [32]byte(g.operator) || issuer == [32]byte(g.withdrawalSigner.Public().(ed25519.PublicKey)) ||
		!bytes.Equal(issuer[:], g.renewal.acpRenewal.issuer) || policy != g.renewal.acpRenewal.policy {
		return errLiveLab
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != 0 {
		return errLiveLab
	}
	g.cold = &coldJournal{dir: dir, issuer: issuer, policy: policy, renewable: true}
	return nil
}
func (g *liveLabGate) coldPoisoned() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cold != nil && g.cold.invalid
}
func validateColdRenewalCheckpoint(b coldCheckpointBody, capacity int, service string) error {
	if !b.Renewable {
		if len(b.Renewals) != 0 || len(b.RenewalPins) != 0 {
			return errLiveLab
		}
		return nil
	}
	if len(b.Renewals) > splitMultiMaxRevisions || len(b.RenewalPins) != len(b.Current) || len(b.RenewalPins) > capacity || len(b.Current)+len(b.Retired) > coldMaxDigests {
		return errLiveLab
	}
	retired, current := make(map[[32]byte]bool), make(map[[32]byte]bool)
	if coldDecodeDigests(b.Retired, retired, coldMaxDigests) != nil || coldDecodeDigests(b.Current, current, capacity) != nil {
		return errLiveLab
	}
	for d := range current {
		if retired[d] {
			return errLiveLab
		}
	}
	latest := make(map[[32]byte]acpSuccessorDecision)
	used := make(map[[32]byte]bool)
	digestOwners := make(map[[32]byte][32]byte)
	var rev uint64
	for _, d := range b.Renewals {
		if !validACPLineageDecision(d) || d.Request.Installation != b.Installation || d.Request.Service != service || d.Revision <= rev || d.Revision > b.Revision ||
			!retired[d.Request.Previous] || (!retired[d.Successor] && !current[d.Successor]) || used[d.Successor] {
			return errLiveLab
		}
		if old, ok := latest[d.Owner]; ok {
			if d.Request.Previous != old.Successor || d.Request.Generation != old.Generation || d.Request.Device != old.Request.Device || d.Request.Proof != old.Request.Proof {
				return errLiveLab
			}
		} else if d.Request.Generation != 1 {
			return errLiveLab
		}
		for _, digest := range [][32]byte{d.Request.Previous, d.Successor} {
			if owner, ok := digestOwners[digest]; ok && owner != d.Owner {
				return errLiveLab
			}
			digestOwners[digest] = d.Owner
		}
		latest[d.Owner] = d
		used[d.Successor] = true
		rev = d.Revision
	}
	seenOwner := make(map[[32]byte]bool)
	seenDigest := make(map[[32]byte]bool)
	var last [32]byte
	for i, p := range b.RenewalPins {
		a := p.Admission
		if a.Owner == ([32]byte{}) || a.Leaf == ([32]byte{}) || a.Proof == ([32]byte{}) || a.Expires <= 0 ||
			!current[a.Digest] || seenOwner[a.Owner] || seenDigest[a.Digest] || (i > 0 && bytes.Compare(last[:], a.Owner[:]) >= 0) {
			return errLiveLab
		}
		if d, ok := latest[a.Owner]; ok {
			if p.Generation != d.Generation || a.Digest != d.Successor || a.Leaf != d.Request.Device || a.Proof != d.Request.Proof || a.Expires != d.Deadline {
				return errLiveLab
			}
		} else if p.Generation != 1 {
			return errLiveLab
		}
		if owner, ok := digestOwners[a.Digest]; ok && owner != a.Owner {
			return errLiveLab
		}
		seenOwner[a.Owner] = true
		seenDigest[a.Digest] = true
		last = a.Owner
	}
	return nil
}

// Joined lab evidence: read the actual canonical checkpoint through a new
// gate object using the separately retained pin and exact independently
// collected real ACP successor decisions. A recovered renewable journal
// stays quarantined; it must not use the current-only boot receipt path.
func verifyJoinedRenewalCheckpoint(g *liveLabGate, expected []acpSuccessorDecision) error {
	g.mu.Lock()
	if g.cold == nil || !g.cold.renewable || g.cold.invalid {
		g.mu.Unlock()
		return errLiveLab
	}
	pin := g.cold.pin
	dir := g.cold.dir
	if expected == nil {
		expected = append([]acpSuccessorDecision(nil), g.cold.renewals...)
	}
	actual := make(map[[32]byte]coldAdmission, len(g.pins))
	retired := make(map[[32]byte]bool, len(g.retired))
	for _, p := range g.pins {
		a, ok := coldAdmissionFor(p)
		if !ok {
			g.mu.Unlock()
			return errLiveLab
		}
		actual[p.Digest] = a
	}
	for d, v := range g.retired {
		if v {
			retired[d] = true
		}
	}
	key := append(ed25519.PrivateKey(nil), g.withdrawalSigner...)
	scope := g.routeScope()
	fresh := &liveLabGate{installation: g.installation, operator: g.operator, floor: g.floor, capacity: g.capacity, commissioned: &scope}
	g.mu.Unlock()
	defer clear(key)
	if _, e := fresh.enablePinnedWithdrawalReceipts(key, pin.ReceiptPin); e != nil {
		return e
	}
	defer clear(fresh.withdrawalSigner)
	if e := fresh.restoreColdJournal(dir, pin); e != nil {
		return e
	}
	if !pin.Renewable || !fresh.cold.renewable || len(fresh.pins) != 0 || len(fresh.cold.renewals) != len(expected) {
		return errLiveLab
	}
	for i, d := range expected {
		if fresh.cold.renewals[i] != d || !fresh.retired[d.Request.Previous] || !fresh.retired[d.Successor] || fresh.permits(d.Successor) {
			return errLiveLab
		}
	}
	raw, e := readColdCheckpoint(dir)
	if e != nil {
		return e
	}
	var cp coldCheckpoint
	if json.Unmarshal(raw, &cp) != nil || len(cp.Body.RenewalPins) != len(actual) || len(cp.Body.Retired) != len(retired) {
		return errLiveLab
	}
	for _, p := range cp.Body.RenewalPins {
		if actual[p.Admission.Digest] != p.Admission || !fresh.retired[p.Admission.Digest] || fresh.permits(p.Admission.Digest) {
			return errLiveLab
		}
	}
	for d := range retired {
		if !fresh.retired[d] {
			return errLiveLab
		}
	}
	if fresh.checkColdApplyLocked(liveSnapshot{Revision: pin.Revision + 1, Recovery: &fresh.cold.challenge}, nil) == nil {
		return errLiveLab
	}
	if validColdBootWithdrawal(coldBootWithdrawalBody{Anchor: pin, BootChallenge: fresh.cold.challenge, Owner: [32]byte{1}, Leaf: [32]byte{1}, Proof: [32]byte{1}, Digest: [32]byte{1}, Expires: 1, Generation: 1}) {
		return errLiveLab
	}
	return nil
}

// The opt-in durable path cannot sign a current acknowledgement until its
// exact just-saved signed checkpoint is independently readable. The ordinary
// lab profiles retain their existing floor-only checks.
func (g *liveLabGate) coldReceiptReadyLocked(d *acpSuccessorDecision) bool {
	if g.cold == nil {
		return true
	}
	if g.cold.invalid || g.cold.pin.Revision != g.revision || g.cold.pin.Snapshot != g.checksum {
		return false
	}
	raw, e := readColdCheckpoint(g.cold.dir)
	if e != nil || sha256.Sum256(raw) != g.cold.pin.Checkpoint {
		return false
	}
	if d == nil {
		return true
	}
	if !g.cold.renewable {
		return false
	}
	for _, known := range g.cold.renewals {
		if known == *d {
			return true
		}
	}
	return false
}
