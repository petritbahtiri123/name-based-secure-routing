//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
)

// Distinct local lab evidence contract. The v1 adjacent withdrawal domain,
// frozen transport and ACP wire bodies remain unchanged. No authorization
// may be restored from this proof alone.
const acpWithdrawalV2Domain = "NBSR isolated ACP interleaved withdrawal v2\x00"

type acpWithdrawalV2Pending struct {
	Proof RoadmapACPCommitProof
	Lease *renewalLabLease
}
type acpWithdrawalV2Body struct {
	Applied  RoadmapACPCommitProof
	Terminal coldRestartPin
}
type acpWithdrawalV2Receipt struct {
	Body      acpWithdrawalV2Body
	Signature [64]byte
}

func (g *liveLabGate) enableACPWithdrawalV2() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.acpWithdrawalV2 != nil || g.revision != 0 || len(g.pins) != 0 || g.capacity < 2 || g.capacity > splitMultiMaxDevices || g.cold == nil || !g.cold.renewable || g.commissioned == nil || g.renewal == nil {
		return errLiveLab
	}
	g.acpWithdrawalV2 = make(map[[32]byte]acpWithdrawalV2Pending, g.capacity)
	g.acpAdmissionV2 = make(map[[32]byte]acpSuccessorDecision, g.capacity)
	return nil
}

// Called under the authority mutation lock after the real gateway's applied
// successor receipt was signed. The old one-use preview is moved to a bounded
// per-owner slot, never reconstructed from a historical retired digest.
func (g *liveLabGate) captureACPWithdrawalV2(proof RoadmapACPCommitProof) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := acpSuccessorDecisionFor(proof.Body)
	p := g.acpLineagePending
	if !ok || g.acpWithdrawalV2 == nil || len(g.acpWithdrawalV2) >= g.capacity || p == nil || p.Decision != d || p.Lease == nil || p.Lease.ctx.Err() != nil || g.acpSuccessorPending != nil ||
		g.cold == nil || !g.cold.renewable || g.cold.invalid || len(g.withdrawalSigner) != ed25519.PrivateKeySize || g.revision != d.Revision ||
		!validACPCommitProof(proof, g.cold.pin.ReceiptPin) || proof.Body.ACP.Snapshot != g.checksum || *proof.Body.ACP.Checkpoint != g.cold.pin.Checkpoint || !g.coldReceiptReadyLocked(&d) || !acpCommitFloorOK(g.floor, proof) {
		return errLiveLab
	}
	if fence, found := g.acpAdmissionV2[d.Owner]; !found || fence != d {
		return errLiveLab
	}
	if _, found := g.acpWithdrawalV2[d.Owner]; found {
		return errLiveLab
	}
	current, found := g.pins[d.Request.Device]
	if !found || current.ACPOwner == nil || *current.ACPOwner != d.Owner || current.Digest != d.Successor || current.Proof != d.Request.Proof || current.Expires != d.Deadline || !g.retired[d.Request.Previous] {
		return errLiveLab
	}
	// Own the pointer-bearing signed body; caller changes cannot alter it.
	meta := *proof.Body.ACP
	checkpoint := *meta.Checkpoint
	meta.Checkpoint = &checkpoint
	proof.Body.ACP = &meta
	g.acpWithdrawalV2[d.Owner] = acpWithdrawalV2Pending{Proof: proof, Lease: p.Lease}
	g.acpLineagePending = nil
	return nil
}
func acpWithdrawalV2ProofMatches(a, b RoadmapACPCommitProof) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

// Check both immutable floor markers and the exact separately held current
// signed checkpoint. The applied proof authenticates the earlier pin;
// neither an old source receipt nor an arbitrary retired digest is terminal.
func acpWithdrawalV2TerminalOK(proof RoadmapACPCommitProof, terminal coldRestartPin, floor, checkpoint string, capacity int, service string) bool {
	d, ok := acpSuccessorDecisionFor(proof.Body)
	if !ok || !validACPCommitProof(proof, terminal.ReceiptPin) || !terminal.Renewable || terminal.Installation != d.Request.Installation || service != d.Request.Service ||
		terminal.Revision <= d.Revision || terminal.Revision > splitMultiMaxRevisions || terminal.Checkpoint == ([32]byte{}) || terminal.Snapshot == ([32]byte{}) ||
		terminal.Operator == ([32]byte{}) || terminal.Issuer == ([32]byte{}) || terminal.Policy == ([32]byte{}) || terminal.Scope == ([32]byte{}) ||
		terminal.ReceiptPin == terminal.Operator || terminal.ReceiptPin == terminal.Issuer || terminal.Operator == terminal.Issuer || capacity < 2 || capacity > splitMultiMaxDevices ||
		floor == checkpoint || !coldOwnedDir(floor) || !coldOwnedDir(checkpoint) || !recoveryCommitFloor(RoadmapACPCommitRecoveryContext{Anchor: terminal, FloorDir: floor}) || !acpCommitFloorOK(floor, proof) {
		return false
	}
	raw, e := readColdCheckpoint(checkpoint)
	if e != nil || sha256.Sum256(raw) != terminal.Checkpoint {
		return false
	}
	var cp coldCheckpoint
	if json.Unmarshal(raw, &cp) != nil || coldPinFor(cp.Body, raw) != terminal {
		return false
	}
	canon, e := json.Marshal(cp)
	msg, f := coldSigningBytes(cp.Body)
	if e != nil || f != nil || !bytes.Equal(canon, raw) || !ed25519.Verify(terminal.ReceiptPin[:], msg, cp.Signature[:]) || validateColdRenewalCheckpoint(cp.Body, capacity, service) != nil {
		return false
	}
	retired := map[[32]byte]bool{}
	if coldDecodeDigests(cp.Body.Retired, retired, coldMaxDigests) != nil || !retired[d.Request.Previous] || !retired[d.Successor] {
		return false
	}
	seen := false
	for _, known := range cp.Body.Renewals {
		if known == d {
			seen = true
		}
		if known.Owner == d.Owner && known.Revision > d.Revision {
			return false
		}
	}
	for _, p := range cp.Body.RenewalPins {
		if p.Admission.Owner == d.Owner || p.Admission.Leaf == d.Request.Device || p.Admission.Digest == d.Request.Previous || p.Admission.Digest == d.Successor {
			return false
		}
	}
	return seen
}

// Caller holds the authority mutation lock. A premature/failed request emits
// no signature; a successful terminal proof consumes the owner slot once.
// Source recovery requires a separate independently verified disposition.
func (g *liveLabGate) buildACPWithdrawalV2Locked(owner [32]byte) (acpWithdrawalV2Receipt, error) {
	p, ok := g.acpWithdrawalV2[owner]
	if !ok || g.cold == nil || g.cold.invalid || g.renewal == nil || g.renewal.renewal == nil || len(g.withdrawalSigner) != ed25519.PrivateKeySize {
		return acpWithdrawalV2Receipt{}, errLiveLab
	}
	d, ok := acpSuccessorDecisionFor(p.Proof.Body)
	label := fmt.Sprintf("%x", owner)
	if _, fenced := g.acpAdmissionV2[owner]; fenced {
		return acpWithdrawalV2Receipt{}, errLiveLab
	}
	if !ok || d.Owner != owner || p.Lease == nil || p.Lease.ctx.Err() == nil || g.renewal.renewal.leases[label] != nil || g.renewal.grants[label] != nil || len(g.active[d.Request.Previous]) != 0 || len(g.active[d.Successor]) != 0 ||
		!g.coldReceiptReadyLocked(&d) || !acpWithdrawalV2TerminalOK(p.Proof, g.cold.pin, g.floor, g.cold.dir, g.capacity, g.routeScope().service) {
		return acpWithdrawalV2Receipt{}, errLiveLab
	}
	if _, present := g.pins[d.Request.Device]; present {
		return acpWithdrawalV2Receipt{}, errLiveLab
	}
	for _, pin := range g.pins {
		if pin.Digest == d.Request.Previous || pin.Digest == d.Successor || (pin.ACPOwner != nil && *pin.ACPOwner == owner) {
			return acpWithdrawalV2Receipt{}, errLiveLab
		}
	}
	body := acpWithdrawalV2Body{Applied: p.Proof, Terminal: g.cold.pin}
	msg, e := renewalLabSigningBytes(acpWithdrawalV2Domain, body)
	if e != nil {
		return acpWithdrawalV2Receipt{}, e
	}
	receipt := acpWithdrawalV2Receipt{Body: body, Signature: [64]byte(ed25519.Sign(g.withdrawalSigner, msg))}
	return receipt, nil
}

// The independently observed latest pin may be newer than the signed
// terminal result. Both historical floor markers must still be exact; the
// latest signed checkpoint must prove the same owner remains absent. We
// authenticate the obsolete terminal checkpoint hash in its signed receipt,
// not claim to reconstruct the obsolete bytes.
func verifyACPWithdrawalV2(r acpWithdrawalV2Receipt, expected RoadmapACPCommitProof, latest coldRestartPin, floor, checkpoint string, capacity int, service string) error {
	terminal := r.Body.Terminal
	if !acpWithdrawalV2ProofMatches(r.Body.Applied, expected) || terminal.Revision <= expected.Body.Revision || terminal.Revision > latest.Revision ||
		terminal.Installation != latest.Installation || terminal.Operator != latest.Operator || terminal.ReceiptPin != latest.ReceiptPin || terminal.Issuer != latest.Issuer || terminal.Policy != latest.Policy || terminal.Scope != latest.Scope || !terminal.Renewable ||
		terminal.Checkpoint == ([32]byte{}) || terminal.Snapshot == ([32]byte{}) || (terminal.Revision == latest.Revision && terminal != latest) ||
		!acpWithdrawalV2TerminalOK(expected, latest, floor, checkpoint, capacity, service) {
		return errLiveLab
	}
	marker, e := os.ReadFile(filepath.Join(floor, strconv.FormatUint(terminal.Revision, 10)))
	if e != nil || !bytes.Equal(marker, terminal.Snapshot[:]) {
		return errLiveLab
	}
	msg, e := renewalLabSigningBytes(acpWithdrawalV2Domain, r.Body)
	if e != nil || !ed25519.Verify(latest.ReceiptPin[:], msg, r.Signature[:]) {
		return errLiveLab
	}
	return nil
}
func acpWithdrawalV2Path(dir string, owner [32]byte) string {
	return filepath.Join(dir, fmt.Sprintf("%x.v2", owner))
}
func acpWithdrawalV2DirectoryOK(dir, floor, checkpoint string) bool {
	return dir != floor && dir != checkpoint && coldOwnedDir(dir)
}
func readACPWithdrawalV2(dir string, expected RoadmapACPCommitProof, latest coldRestartPin, floor, checkpoint string, capacity int, service string) (acpWithdrawalV2Receipt, error) {
	var zero acpWithdrawalV2Receipt
	d, ok := acpSuccessorDecisionFor(expected.Body)
	if !ok || !acpWithdrawalV2DirectoryOK(dir, floor, checkpoint) {
		return zero, errLiveLab
	}
	p := acpWithdrawalV2Path(dir, d.Owner)
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > renewalLabMaxBody || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		return zero, errLiveLab
	}
	f, e := os.Open(p)
	if e != nil {
		return zero, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !os.SameFile(st, opened) {
		return zero, errLiveLab
	}
	raw, e := io.ReadAll(io.LimitReader(f, renewalLabMaxBody+1))
	if e != nil || len(raw) > renewalLabMaxBody {
		return zero, errLiveLab
	}
	var r acpWithdrawalV2Receipt
	if json.Unmarshal(raw, &r) != nil {
		return zero, errLiveLab
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(canon, raw) || verifyACPWithdrawalV2(r, expected, latest, floor, checkpoint, capacity, service) != nil {
		return zero, errLiveLab
	}
	return r, nil
}

// The authority mutation lock is held by the caller; local disk only. No
// receipt is released and no slot consumed before exact durable readback.
// A partial/uncertain publication leaves target denied; there is no fallback
// to v1 or overwrite/reissue of that terminal record.
func (g *liveLabGate) storeACPWithdrawalV2(owner [32]byte, dir string) (acpWithdrawalV2Receipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var zero acpWithdrawalV2Receipt
	if g.cold == nil || !acpWithdrawalV2DirectoryOK(dir, g.floor, g.cold.dir) {
		return zero, errLiveLab
	}
	rows, e := os.ReadDir(dir)
	if e != nil || len(rows) >= g.capacity {
		return zero, errLiveLab
	}
	r, e := g.buildACPWithdrawalV2Locked(owner)
	if e != nil {
		return zero, e
	}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > renewalLabMaxBody {
		return zero, errLiveLab
	}
	f, e := os.OpenFile(acpWithdrawalV2Path(dir, owner), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return zero, e
	}
	n, write := f.Write(raw)
	if n != len(raw) && write == nil {
		write = io.ErrShortWrite
	}
	if e = errors.Join(write, f.Sync(), f.Close()); e != nil {
		return zero, e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return zero, e
		}
		if e = errors.Join(d.Sync(), d.Close()); e != nil {
			return zero, e
		}
	}
	checked, e := readACPWithdrawalV2(dir, r.Body.Applied, g.cold.pin, g.floor, g.cold.dir, g.capacity, g.routeScope().service)
	if e != nil || checked.Signature != r.Signature {
		return zero, errLiveLab
	}
	delete(g.acpWithdrawalV2, owner)
	return checked, nil
}

// Caller holds g.mu. Deny by verified owner, including any unexpectedly
// changed digest; no provisional certificate or candidate can authorize.
func (g *liveLabGate) pendingACPAdmissionV2Locked(pin liveBinding) bool {
	if pin.ACPOwner == nil {
		return false
	}
	_, pending := g.acpAdmissionV2[*pin.ACPOwner]
	return pending
}

// Public-only v2 evidence handoff. The verifier must hold the expected
// applied proof and signing pin independently of these disk paths.
type RoadmapACPWithdrawalV2RecoveryContext struct {
	Anchor                              coldRestartPin
	Capacity                            int
	Service                             string
	ReceiptDir, FloorDir, CheckpointDir string
}

func ReadRoadmapACPWithdrawalV2(r RoadmapACPWithdrawalV2RecoveryContext, expected RoadmapACPCommitProof, gateway [32]byte) (acpWithdrawalV2Receipt, error) {
	if gateway == ([32]byte{}) || gateway != r.Anchor.ReceiptPin || !validACPCommitProof(expected, gateway) {
		return acpWithdrawalV2Receipt{}, errLiveLab
	}
	return readACPWithdrawalV2(r.ReceiptDir, expected, r.Anchor, r.FloorDir, r.CheckpointDir, r.Capacity, r.Service)
}

// Verify a previously verified and independently retained public applied
// proof, not raw grant bytes. The retaining source authenticates its exact
// receipt digest; the gateway signature authenticates the signed body.
func VerifyRoadmapACPWithdrawalV2Applied(proof RoadmapACPCommitProof, gateway [32]byte) error {
	if !validACPCommitProof(proof, gateway) {
		return errLiveLab
	}
	return nil
}
