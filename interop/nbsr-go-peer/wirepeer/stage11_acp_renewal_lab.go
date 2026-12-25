//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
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
	"time"

	"nbsr.local/interop/nbsr-go-peer/internal/authority"
)

// The separately commissioned ACP profile receives actual source-issued
// candidates from an owned lab client before gateway apply. It never issues
// its own ACP grants. No network call occurs under the gateway mutation lock.
type acpRenewalCandidate struct {
	request renewalLabRequest
	wire    []byte
}
type acpRenewalLab struct {
	issuer, pin               ed25519.PublicKey
	policy                    [32]byte
	candidates                map[[32]byte]acpRenewalCandidate
	confirmed                 func(context.Context, [32]byte, [32]byte, [32]byte, uint64, []byte) (RoadmapACPCommitOutcome, error)
	sourcePin                 [32]byte
	lastSourceRevision        uint64
	commitDir                 string
	withdrawalDir             string
	savedWithdrawals          map[[32]byte]bool
	pendingV2                 map[string]*acpPendingV2Confirmation
	withdrawalV2Dir           string
	lastGatewayCommitRevision uint64
	retentionV2               *RoadmapACPRetentionHooksV2
	retentionDirV2            string
	lastRetentionClockV2      RoadmapACPRetentionClockFloorV2
}
type acpRenewalReceiptContext struct {
	Owner, Snapshot [32]byte
	IssuedAt        uint64
	Checkpoint      *[32]byte `json:",omitempty"`
}

func verifyACPCandidate(wire []byte, issuer ed25519.PublicKey, scope ingressRouteScope, policy, proof [32]byte, now time.Time) (authority.VerifiedRouteGrant, error) {
	if len(issuer) != ed25519.PublicKeySize || policy == ([32]byte{}) || now.IsZero() || len(wire) == 0 || len(wire) > 4096 {
		return authority.VerifiedRouteGrant{}, errLiveLab
	}
	g, err := authority.VerifyRouteGrant(wire, issuer, []byte(scope.issuerKID), uint64(now.Unix()))
	if err != nil || g.Digest != sha256.Sum256(wire) || g.ClientSessionKeyThumbprint != sha256.Sum256(proof[:]) ||
		g.ServiceID != scope.service || g.PolicyHash != policy || len(g.DestinationEdges) != 1 || g.DestinationEdges[0] != scope.destinationEdge ||
		g.AllowedTransport != "tcp" || len(g.AllowedPorts) != 1 || g.AllowedPorts[0] != scope.port ||
		g.NotBefore > uint64(now.Unix()) || g.ExpiresAt <= uint64(now.Unix()) || g.ExpiresAt-g.NotBefore > uint64(splitMultiMaxGrantTTL/time.Second) {
		return authority.VerifiedRouteGrant{}, errLiveLab
	}
	return g, nil
}

type acpSuccessorDecision struct {
	Request                        renewalLabRequest
	Owner, Successor               [32]byte
	Generation, Revision, IssuedAt uint64
	Deadline                       int64
}

func acpSuccessorDecisionFor(body renewalLabReceiptBody) (acpSuccessorDecision, bool) {
	if body.ACP == nil {
		return acpSuccessorDecision{}, false
	}
	return acpSuccessorDecision{Request: body.Request, Owner: body.ACP.Owner, Successor: body.Successor, Generation: body.Generation, Revision: body.Revision, IssuedAt: body.ACP.IssuedAt, Deadline: body.Deadline}, true
}

// Preview only the exact currently admitted owner/lease; a later signer
// cannot invent a challenge for a previously applied policy snapshot.
func (g *liveLabGate) prepareACPSuccessorReceipt(body renewalLabReceiptBody, lease *renewalLabLease) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	d, ok := acpSuccessorDecisionFor(body)
	current, found := g.pins[body.Request.Device]
	if _, pending := g.acpAdmissionV2[d.Owner]; pending {
		return errLiveLab
	}
	if !ok || !found || g.commissioned == nil || g.renewal == nil || g.acpSuccessorPending != nil || g.acpLineagePending != nil || lease == nil || lease.ctx.Err() != nil ||
		lease.current != d.Request.Previous || lease.device != d.Request.Device || lease.proof != d.Request.Proof || lease.binding != d.Request.Binding || lease.session != d.Request.Session || lease.channel != d.Request.Channel || lease.generation != d.Request.Generation ||
		len(g.withdrawalSigner) != ed25519.PrivateKeySize || d.Request.Installation != g.installation ||
		d.Request.Request == ([16]byte{}) || d.Revision != g.revision+1 || d.Generation != d.Request.Generation+1 ||
		current.ACPOwner == nil || *current.ACPOwner != d.Owner || current.Digest != d.Request.Previous ||
		current.Proof != d.Request.Proof || g.retired[current.Digest] || d.Successor == current.Digest ||
		d.Deadline <= current.Expires || time.Now().Unix() >= current.Expires {
		return errLiveLab
	}
	g.acpSuccessorPending = &d
	g.acpLineagePending = &acpLineagePreview{Decision: d, Lease: lease}
	return nil
}

func (g *liveLabGate) abandonACPSuccessorReceipt(body renewalLabReceiptBody) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if d, ok := acpSuccessorDecisionFor(body); ok {
		if g.acpSuccessorPending != nil && *g.acpSuccessorPending == d {
			g.acpSuccessorPending = nil
		}
		if g.acpLineagePending != nil && g.acpLineagePending.Decision == d {
			g.acpLineagePending = nil
		}
	}
}

// A signed applied successor is not a source/operator assertion. The
// independent gateway key signs only a matching current pin and durable floor.
func (g *liveLabGate) signAppliedACPSuccessor(body renewalLabReceiptBody, wire []byte) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	decision, ok := acpSuccessorDecisionFor(body)
	if !ok || g.acpSuccessorPending == nil || *g.acpSuccessorPending != decision {
		return nil, errLiveLab
	}
	g.acpSuccessorPending = nil
	if g.commissioned == nil || g.renewal == nil || body.ACP == nil || len(g.withdrawalSigner) != ed25519.PrivateKeySize ||
		body.Request.Installation != g.installation || body.Revision != g.revision ||
		body.Generation != body.Request.Generation+1 || sha256.Sum256(wire) != body.Successor ||
		!g.retired[body.Request.Previous] {
		return nil, errLiveLab
	}
	pin, ok := g.pins[body.Request.Device]
	if !ok || pin.ACPOwner == nil || *pin.ACPOwner != body.ACP.Owner || pin.Proof != body.Request.Proof ||
		pin.Digest != body.Successor || pin.Expires != body.Deadline || time.Now().Unix() >= pin.Expires {
		return nil, errLiveLab
	}
	rev, checksum, err := readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if err != nil || rev != g.revision || checksum != g.checksum || checksum == ([32]byte{}) {
		return nil, errLiveLab
	}
	if !g.coldReceiptReadyLocked(&decision) {
		return nil, errLiveLab
	}
	meta := *body.ACP
	meta.Snapshot = checksum
	if g.cold != nil {
		checkpoint := g.cold.pin.Checkpoint
		meta.Checkpoint = &checkpoint
	}
	body.ACP = &meta
	msg, err := renewalLabSigningBytes(renewalLabReceiptDomain, body)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(renewalLabReceipt{Body: body, Grant: wire, Signature: [64]byte(ed25519.Sign(g.withdrawalSigner, msg))})
	if err != nil || len(raw) > renewalLabMaxBody {
		return nil, errLiveLab
	}
	return raw, nil
}

func verifyACPRenewalReceipt(raw []byte, expected renewalLabRequest, owner [32]byte, pin, issuer ed25519.PublicKey, scope ingressRouteScope, policy [32]byte, now time.Time) (renewalLabReceipt, error) {
	var result renewalLabReceipt
	if len(raw) == 0 || len(raw) > renewalLabMaxBody || len(pin) != ed25519.PublicKeySize || json.Unmarshal(raw, &result) != nil {
		return result, errLiveLab
	}
	canon, err := json.Marshal(result)
	if err != nil || !bytes.Equal(raw, canon) {
		return result, errLiveLab
	}
	body := result.Body
	if body.ACP == nil || owner == ([32]byte{}) || body.ACP.Owner != owner || body.ACP.Snapshot == ([32]byte{}) ||
		body.Request != expected || body.Generation != expected.Generation+1 || body.Revision == 0 ||
		body.AcceptedAt <= 0 || body.AcceptedAt > now.Unix() || body.Deadline <= now.Unix() ||
		body.Deadline <= body.AcceptedAt || uint64(body.Deadline-body.AcceptedAt) > expected.Seconds ||
		body.Successor == expected.Previous || body.ACP.IssuedAt > uint64(body.AcceptedAt) {
		return result, errLiveLab
	}
	msg, err := renewalLabSigningBytes(renewalLabReceiptDomain, body)
	if err != nil || !ed25519.Verify(pin, msg, result.Signature[:]) {
		return result, errLiveLab
	}
	grant, err := verifyACPCandidate(result.Grant, issuer, scope, policy, expected.Proof, now)
	if err != nil || grant.Digest != body.Successor || grant.NotBefore != body.ACP.IssuedAt || grant.ExpiresAt != uint64(body.Deadline) {
		return result, errLiveLab
	}
	return result, nil
}

// The same authenticated original renewal decision authorizes at most one
// complete-lineage withdrawal acknowledgement; an arbitrary retired digest
// cannot be substituted. No grant bytes are stored in this receipt.
const acpLineageWithdrawalDomain = "NBSR isolated ACP lineage withdrawal v1\x00"

type acpLineagePreview struct {
	Decision acpSuccessorDecision
	Lease    *renewalLabLease
}
type acpLineageWithdrawalBody struct {
	Decision acpSuccessorDecision
	Revision uint64
	Snapshot [32]byte
}
type acpLineageWithdrawalReceipt struct {
	Body      acpLineageWithdrawalBody
	Signature [64]byte
}

func validACPLineageDecision(d acpSuccessorDecision) bool {
	r := d.Request
	return d.Owner != ([32]byte{}) && r.Device != ([32]byte{}) && r.Proof != ([32]byte{}) &&
		r.Binding != ([32]byte{}) && r.Installation != ([16]byte{}) && r.Session != ([16]byte{}) &&
		r.Channel != ([16]byte{}) && r.Request != ([16]byte{}) && r.Previous != ([32]byte{}) &&
		d.Successor != ([32]byte{}) && d.Successor != r.Previous && r.Generation > 0 &&
		d.Generation == r.Generation+1 && d.Generation <= splitMultiMaxRevisions &&
		d.Revision > 1 && d.Revision < splitMultiMaxRevisions && d.IssuedAt > 0 &&
		d.Deadline > 0 && uint64(d.Deadline) > d.IssuedAt
}

// Called under the authority mutation lock after the actual signed empty-owner
// update and confirmed local cancellation. The preview was captured while the
// predecessor was still current, not from retirement metadata after the fact.
func (g *liveLabGate) signAppliedACPLineageWithdrawal(d acpSuccessorDecision) (acpLineageWithdrawalReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	p := g.acpLineagePending
	if p == nil || p.Decision != d {
		return acpLineageWithdrawalReceipt{}, errLiveLab
	}
	g.acpLineagePending = nil
	label := fmt.Sprintf("%x", d.Owner)
	if !validACPLineageDecision(d) || g.commissioned == nil || g.renewal == nil ||
		g.renewal.renewal == nil || len(g.withdrawalSigner) != ed25519.PrivateKeySize ||
		g.installation != d.Request.Installation || g.revision != d.Revision+1 ||
		p.Lease.ctx.Err() == nil || g.renewal.renewal.leases[label] != nil || g.renewal.grants[label] != nil ||
		!g.retired[d.Request.Previous] || !g.retired[d.Successor] ||
		len(g.active[d.Request.Previous]) != 0 || len(g.active[d.Successor]) != 0 {
		return acpLineageWithdrawalReceipt{}, errLiveLab
	}
	if _, ok := g.pins[d.Request.Device]; ok {
		return acpLineageWithdrawalReceipt{}, errLiveLab
	}
	for _, pin := range g.pins {
		if pin.Digest == d.Request.Previous || pin.Digest == d.Successor || (pin.ACPOwner != nil && *pin.ACPOwner == d.Owner) {
			return acpLineageWithdrawalReceipt{}, errLiveLab
		}
	}
	rev, sum, err := readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if err != nil || rev != g.revision || sum != g.checksum || sum == ([32]byte{}) {
		return acpLineageWithdrawalReceipt{}, errLiveLab
	}
	if !g.coldReceiptReadyLocked(&d) {
		return acpLineageWithdrawalReceipt{}, errLiveLab
	}
	body := acpLineageWithdrawalBody{Decision: d, Revision: rev, Snapshot: sum}
	msg, err := renewalLabSigningBytes(acpLineageWithdrawalDomain, body)
	if err != nil {
		return acpLineageWithdrawalReceipt{}, err
	}
	return acpLineageWithdrawalReceipt{Body: body, Signature: [64]byte(ed25519.Sign(g.withdrawalSigner, msg))}, nil
}
func verifyACPLineageWithdrawal(receipt acpLineageWithdrawalReceipt, expected acpSuccessorDecision, key ed25519.PublicKey) error {
	if !validACPLineageDecision(expected) || len(key) != ed25519.PublicKeySize ||
		receipt.Body.Decision != expected || receipt.Body.Revision != expected.Revision+1 ||
		receipt.Body.Snapshot == ([32]byte{}) {
		return errLiveLab
	}
	msg, err := renewalLabSigningBytes(acpLineageWithdrawalDomain, receipt.Body)
	if err != nil || !ed25519.Verify(key, msg, receipt.Signature[:]) {
		return errLiveLab
	}
	return nil
}

// One immutable receipt per owner in a separate, owned lab directory. The
// caller tracks successful storage, never authorizes from a failed write.
// The actual gateway signer remains ephemeral; this is source-recovery
// evidence, not a gateway reboot or production durability contract.
func persistACPLineageWithdrawal(dir string, receipt acpLineageWithdrawalReceipt, capacity int) error {
	if capacity < 1 || capacity > splitMultiMaxDevices || !validACPLineageDecision(receipt.Body.Decision) {
		return errLiveLab
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) >= capacity {
		return errLiveLab
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > renewalLabMaxBody {
		return errLiveLab
	}
	path := filepath.Join(dir, fmt.Sprintf("%x", receipt.Body.Decision.Owner))
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, werr := f.Write(raw)
	if n != len(raw) && werr == nil {
		werr = io.ErrShortWrite
	}
	if err = errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return err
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
func readACPLineageWithdrawal(dir, floor string, expected acpSuccessorDecision, key ed25519.PublicKey) (acpLineageWithdrawalReceipt, error) {
	var receipt acpLineageWithdrawalReceipt
	if !validACPLineageDecision(expected) {
		return receipt, errLiveLab
	}
	path := filepath.Join(dir, fmt.Sprintf("%x", expected.Owner))
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() < 1 || stat.Size() > renewalLabMaxBody {
		return receipt, errLiveLab
	}
	f, err := os.Open(path)
	if err != nil {
		return receipt, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(stat, actual) || !actual.Mode().IsRegular() {
		return receipt, errLiveLab
	}
	raw, err := io.ReadAll(io.LimitReader(f, renewalLabMaxBody+1))
	if err != nil || len(raw) > renewalLabMaxBody || json.Unmarshal(raw, &receipt) != nil {
		return receipt, errLiveLab
	}
	canon, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(raw, canon) || verifyACPLineageWithdrawal(receipt, expected, key) != nil {
		return receipt, errLiveLab
	}
	// Later sibling policy revisions are fine; the exact applied withdrawal
	// marker must still exist and be consistent with the signed acknowledgement.
	revision, _, err := readLiveLabFloorBounded(floor, splitMultiMaxRevisions)
	if err != nil || revision < receipt.Body.Revision {
		return receipt, errLiveLab
	}
	marker, err := os.ReadFile(filepath.Join(floor, strconv.FormatUint(receipt.Body.Revision, 10)))
	if err != nil || !bytes.Equal(marker, receipt.Body.Snapshot[:]) {
		return receipt, errLiveLab
	}
	return receipt, nil
}

// RoadmapACPRecoveryContext is the independently pinned expected decision and
// floor for a synthetic verifier process. It carries no signing key, grant,
// capability, credential, or application payload. Recovery validates a past
// withdrawal only and does not restore gateway admission.
type RoadmapACPRecoveryContext struct {
	Decision             acpSuccessorDecision
	Pin                  [32]byte
	FloorRevision        uint64
	FloorChecksum        [32]byte
	ReceiptDir, FloorDir string
}

type RoadmapACPLineageWithdrawalReceipt = acpLineageWithdrawalReceipt

func VerifyRoadmapACPRecovery(r RoadmapACPRecoveryContext) error {
	_, e := ReadRoadmapACPRecovery(r)
	return e
}
func ReadRoadmapACPRecovery(r RoadmapACPRecoveryContext) (RoadmapACPLineageWithdrawalReceipt, error) {
	if r.Pin == ([32]byte{}) || r.FloorChecksum == ([32]byte{}) ||
		r.FloorRevision < r.Decision.Revision+1 || r.FloorRevision > splitMultiMaxRevisions ||
		!filepath.IsAbs(r.ReceiptDir) || !filepath.IsAbs(r.FloorDir) ||
		filepath.Clean(r.ReceiptDir) != r.ReceiptDir || filepath.Clean(r.FloorDir) != r.FloorDir ||
		r.ReceiptDir == r.FloorDir || !validACPLineageDecision(r.Decision) {
		return RoadmapACPLineageWithdrawalReceipt{}, errLiveLab
	}
	for _, dir := range []string{r.ReceiptDir, r.FloorDir} {
		stat, e := os.Lstat(dir)
		if e != nil || !stat.IsDir() || stat.Mode()&os.ModeSymlink != 0 {
			return RoadmapACPLineageWithdrawalReceipt{}, errLiveLab
		}
	}
	rev, sum, e := readLiveLabFloorBounded(r.FloorDir, splitMultiMaxRevisions)
	if e != nil || rev != r.FloorRevision || sum != r.FloorChecksum {
		return RoadmapACPLineageWithdrawalReceipt{}, errLiveLab
	}
	receipt, e := readACPLineageWithdrawal(r.ReceiptDir, r.FloorDir, r.Decision, r.Pin[:])
	if e != nil {
		return RoadmapACPLineageWithdrawalReceipt{}, e
	}
	// A concurrent floor replacement or advancement invalidates this exact
	// recovery context. The caller must obtain a fresh independent floor pin.
	rev, sum, e = readLiveLabFloorBounded(r.FloorDir, splitMultiMaxRevisions)
	if e != nil || rev != r.FloorRevision || sum != r.FloorChecksum {
		return RoadmapACPLineageWithdrawalReceipt{}, errLiveLab
	}
	return receipt, nil
}

// Independent source commit evidence is separate from the gateway applied
// journal. It contains the signed receipt body and hash, never raw grants.
const acpSourceCommitDomain = "NBSR isolated ACP durable source commit v1\x00"

type RoadmapACPCommitProof struct {
	Body             renewalLabReceiptBody
	GatewaySignature [64]byte
	ReceiptDigest    [32]byte
}
type RoadmapACPCommitOutcome struct {
	Proof          RoadmapACPCommitProof
	SourceRevision uint64
	Signature      [64]byte
}

func validACPCommitProof(p RoadmapACPCommitProof, gateway [32]byte) bool {
	d, ok := acpSuccessorDecisionFor(p.Body)
	m := p.Body.ACP
	if !ok || !validACPLineageDecision(d) || gateway == ([32]byte{}) || p.ReceiptDigest == ([32]byte{}) || m.Checkpoint == nil || *m.Checkpoint == ([32]byte{}) || m.Snapshot == ([32]byte{}) || p.Body.AcceptedAt <= 0 || p.Body.Deadline <= p.Body.AcceptedAt || uint64(p.Body.Deadline-p.Body.AcceptedAt) > p.Body.Request.Seconds || m.IssuedAt > uint64(p.Body.AcceptedAt) {
		return false
	}
	msg, err := renewalLabSigningBytes(renewalLabReceiptDomain, p.Body)
	return err == nil && ed25519.Verify(gateway[:], msg, p.GatewaySignature[:])
}

// The source must use an independently provisioned gateway key and its own
// durable prepared row to supply the expected identity, prior and candidate.
func VerifyRoadmapACPCommitReceipt(raw []byte, gateway, owner, prior, successor [32]byte, generation uint64, proofThumbprint [32]byte, now uint64) (RoadmapACPCommitProof, error) {
	var r renewalLabReceipt
	if len(raw) == 0 || len(raw) > renewalLabMaxBody || json.Unmarshal(raw, &r) != nil {
		return RoadmapACPCommitProof{}, errLiveLab
	}
	canon, e := json.Marshal(r)
	defer clear(r.Grant)
	defer clear(canon)
	if e != nil || !bytes.Equal(raw, canon) {
		return RoadmapACPCommitProof{}, errLiveLab
	}
	p := RoadmapACPCommitProof{Body: r.Body, GatewaySignature: r.Signature, ReceiptDigest: sha256.Sum256(raw)}
	if !validACPCommitProof(p, gateway) || r.Body.ACP.Owner != owner || r.Body.Request.Previous != prior || r.Body.Successor != successor || r.Body.Request.Generation != generation || sha256.Sum256(r.Body.Request.Proof[:]) != proofThumbprint || len(r.Grant) == 0 || sha256.Sum256(r.Grant) != successor || uint64(r.Body.AcceptedAt) > now || uint64(r.Body.Deadline) <= now {
		return RoadmapACPCommitProof{}, errLiveLab
	}
	return p, nil
}
func acpCommitBytes(proof RoadmapACPCommitProof, revision uint64) ([]byte, error) {
	return renewalLabSigningBytes(acpSourceCommitDomain, struct {
		Proof          RoadmapACPCommitProof
		SourceRevision uint64
	}{proof, revision})
}

// Only the source authority calls this after its exact durable CAS succeeds.
// Distinct domain from source ledger and gateway receipt signatures.
func SignRoadmapACPCommitOutcome(p RoadmapACPCommitProof, revision uint64, key ed25519.PrivateKey) (RoadmapACPCommitOutcome, error) {
	if revision == 0 || len(key) != ed25519.PrivateKeySize {
		return RoadmapACPCommitOutcome{}, errLiveLab
	}
	msg, e := acpCommitBytes(p, revision)
	if e != nil {
		return RoadmapACPCommitOutcome{}, e
	}
	return RoadmapACPCommitOutcome{Proof: p, SourceRevision: revision, Signature: [64]byte(ed25519.Sign(key, msg))}, nil
}
func verifyACPCommitSignatures(a RoadmapACPCommitOutcome, gateway, source [32]byte) error {
	if source == gateway || source == ([32]byte{}) || a.SourceRevision == 0 || !validACPCommitProof(a.Proof, gateway) {
		return errLiveLab
	}
	msg, e := acpCommitBytes(a.Proof, a.SourceRevision)
	if e != nil || !ed25519.Verify(source[:], msg, a.Signature[:]) {
		return errLiveLab
	}
	return nil
}
func verifyACPCommitOutcome(a RoadmapACPCommitOutcome, expected RoadmapACPCommitProof, gateway, source [32]byte) error {
	if verifyACPCommitSignatures(a, gateway, source) != nil {
		return errLiveLab
	}
	one, e := json.Marshal(a.Proof)
	two, f := json.Marshal(expected)
	if e != nil || f != nil || !bytes.Equal(one, two) {
		return errLiveLab
	}
	return nil
}
func acpCommitPath(dir string, revision uint64) string {
	return filepath.Join(dir, strconv.FormatUint(revision, 10))
}
func acpCommitFloorOK(floor string, p RoadmapACPCommitProof) bool {
	rev, _, e := readLiveLabFloorBounded(floor, splitMultiMaxRevisions)
	if e != nil || rev < p.Body.Revision {
		return false
	}
	marker, e := os.ReadFile(filepath.Join(floor, strconv.FormatUint(p.Body.Revision, 10)))
	return e == nil && bytes.Equal(marker, p.Body.ACP.Snapshot[:])
}
func persistACPCommitOutcome(dir, floor string, a RoadmapACPCommitOutcome, expected RoadmapACPCommitProof, gateway, source [32]byte) error {
	if dir == floor || !coldOwnedDir(dir) || verifyACPCommitOutcome(a, expected, gateway, source) != nil || !acpCommitFloorOK(floor, expected) {
		return errLiveLab
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) >= splitMultiMaxRevisions {
		return errLiveLab
	}
	raw, e := json.Marshal(a)
	if e != nil || len(raw) > renewalLabMaxBody {
		return errLiveLab
	}
	f, e := os.OpenFile(acpCommitPath(dir, expected.Body.Revision), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	n, werr := f.Write(raw)
	if n != len(raw) && werr == nil {
		werr = io.ErrShortWrite
	}
	if e = errors.Join(werr, f.Sync(), f.Close()); e != nil {
		return e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return e
		}
		if e = errors.Join(d.Sync(), d.Close()); e != nil {
			return e
		}
	}
	_, e = readACPCommitOutcome(dir, floor, expected, gateway, source)
	return e
}
func readACPCommitOutcome(dir, floor string, expected RoadmapACPCommitProof, gateway, source [32]byte) (RoadmapACPCommitOutcome, error) {
	var a RoadmapACPCommitOutcome
	if dir == floor || !coldOwnedDir(dir) || !validACPCommitProof(expected, gateway) || !acpCommitFloorOK(floor, expected) {
		return a, errLiveLab
	}
	a, e := readACPCommitOutcomeFile(dir, expected.Body.Revision)
	if e != nil || verifyACPCommitOutcome(a, expected, gateway, source) != nil || !acpCommitFloorOK(floor, expected) {
		return RoadmapACPCommitOutcome{}, errLiveLab
	}
	return a, nil
}

// Bounded canonical disk decoding only. Callers must independently verify
// signatures and exact expected lineage before relying on this record.
func readACPCommitOutcomeFile(dir string, revision uint64) (RoadmapACPCommitOutcome, error) {
	var a RoadmapACPCommitOutcome
	if revision == 0 || revision > splitMultiMaxRevisions || !coldOwnedDir(dir) {
		return a, errLiveLab
	}
	path := acpCommitPath(dir, revision)
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > renewalLabMaxBody || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		return a, errLiveLab
	}
	f, e := os.Open(path)
	if e != nil {
		return a, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return a, errLiveLab
	}
	raw, e := io.ReadAll(io.LimitReader(f, renewalLabMaxBody+1))
	if e != nil || len(raw) > renewalLabMaxBody || json.Unmarshal(raw, &a) != nil {
		return a, errLiveLab
	}
	canon, e := json.Marshal(a)
	if e != nil || !bytes.Equal(raw, canon) {
		return a, errLiveLab
	}
	return a, nil
}

// Public-only cold evidence reader. The caller provisions both trust pins and
// the exact current checkpoint/floor independently; neither keys nor raw
// RouteGrant bytes nor a live gateway/source object are required. Historical
// receipt hashes/checkpoint digests are signed commitments, not a rehash of
// deleted grant bytes or superseded checkpoint bodies. Never restores access.
type RoadmapACPCommitRecoveryContext struct {
	Anchor                              coldRestartPin
	SourcePin                           [32]byte
	Capacity                            int
	Service                             string
	CheckpointDir, FloorDir, OutcomeDir string
}
type RoadmapACPCommitRecovered struct {
	Decision acpSuccessorDecision
	// Zero means unconfirmed; does NOT assert source CAS did not commit.
	SourceRevision                  uint64
	ReceiptDigest, CheckpointDigest [32]byte
}

func recoveryCommitFloor(r RoadmapACPCommitRecoveryContext) bool {
	anchor := r.Anchor
	rev, sum, e := readLiveLabFloorBounded(r.FloorDir, splitMultiMaxRevisions)
	if e != nil || rev != anchor.Revision || sum != anchor.Snapshot {
		return false
	}
	rows, e := os.ReadDir(r.FloorDir)
	return e == nil && uint64(len(rows)) == anchor.Revision
}
func VerifyRoadmapACPCommitRecovery(r RoadmapACPCommitRecoveryContext) ([]RoadmapACPCommitRecovered, error) {
	a := r.Anchor
	if !a.Renewable || a.Installation == ([16]byte{}) || a.Operator == ([32]byte{}) || a.ReceiptPin == ([32]byte{}) || a.Issuer == ([32]byte{}) || a.Policy == ([32]byte{}) || a.Scope == ([32]byte{}) || a.Snapshot == ([32]byte{}) || a.Checkpoint == ([32]byte{}) || a.Revision == 0 || a.Revision > splitMultiMaxRevisions || a.Operator == a.ReceiptPin || a.Operator == a.Issuer || a.ReceiptPin == a.Issuer || r.SourcePin == ([32]byte{}) || r.SourcePin == a.ReceiptPin || r.SourcePin == a.Operator || r.SourcePin == a.Issuer || r.Capacity < 2 || r.Capacity > splitMultiMaxDevices || r.Service == "" || len(r.Service) > 253 || r.FloorDir == r.OutcomeDir || r.CheckpointDir == r.OutcomeDir || r.CheckpointDir == r.FloorDir || !coldOwnedDir(r.CheckpointDir) || !coldOwnedDir(r.FloorDir) || !coldOwnedDir(r.OutcomeDir) || !recoveryCommitFloor(r) {
		return nil, errLiveLab
	}
	raw, e := readColdCheckpoint(r.CheckpointDir)
	if e != nil || sha256.Sum256(raw) != a.Checkpoint {
		return nil, errLiveLab
	}
	var cp coldCheckpoint
	if json.Unmarshal(raw, &cp) != nil || coldPinFor(cp.Body, raw) != a {
		return nil, errLiveLab
	}
	canon, e := json.Marshal(cp)
	msg, f := coldSigningBytes(cp.Body)
	if e != nil || f != nil || !bytes.Equal(raw, canon) || !ed25519.Verify(a.ReceiptPin[:], msg, cp.Signature[:]) || validateColdRenewalCheckpoint(cp.Body, r.Capacity, r.Service) != nil {
		return nil, errLiveLab
	}
	rows, e := os.ReadDir(r.OutcomeDir)
	if e != nil || len(rows) > len(cp.Body.Renewals) || len(rows) > splitMultiMaxRevisions {
		return nil, errLiveLab
	}
	present := make(map[uint64]bool, len(rows))
	for _, row := range rows {
		rev, e := strconv.ParseUint(row.Name(), 10, 64)
		if e != nil || rev == 0 || rev > a.Revision || strconv.FormatUint(rev, 10) != row.Name() || !row.Type().IsRegular() {
			return nil, errLiveLab
		}
		present[rev] = true
	}
	results := make([]RoadmapACPCommitRecovered, 0, len(cp.Body.Renewals))
	var last uint64
	markers := make(map[uint64][32]byte, len(rows))
	for _, d := range cp.Body.Renewals {
		out := RoadmapACPCommitRecovered{Decision: d}
		if present[d.Revision] {
			outcome, e := readACPCommitOutcomeFile(r.OutcomeDir, d.Revision)
			if e != nil || verifyACPCommitSignatures(outcome, a.ReceiptPin, r.SourcePin) != nil || outcome.SourceRevision <= last {
				return nil, errLiveLab
			}
			decision, ok := acpSuccessorDecisionFor(outcome.Proof.Body)
			if !ok || decision != d {
				return nil, errLiveLab
			}
			m := outcome.Proof.Body.ACP
			if d.Revision == a.Revision && (*m.Checkpoint != a.Checkpoint || m.Snapshot != a.Snapshot) {
				return nil, errLiveLab
			}
			marker, e := os.ReadFile(filepath.Join(r.FloorDir, strconv.FormatUint(d.Revision, 10)))
			if e != nil || !bytes.Equal(marker, m.Snapshot[:]) {
				return nil, errLiveLab
			}
			markers[d.Revision] = m.Snapshot
			last = outcome.SourceRevision
			out.SourceRevision = last
			out.ReceiptDigest = outcome.Proof.ReceiptDigest
			out.CheckpointDigest = *m.Checkpoint
			delete(present, d.Revision)
		}
		results = append(results, out)
	}
	if len(present) != 0 || !recoveryCommitFloor(r) {
		return nil, errLiveLab
	}
	// Detect floor/checkpoint changes during evidence readback. An absent ACK
	// is a positive classification of *no authenticated outcome*, not authority.
	current, e := readColdCheckpoint(r.CheckpointDir)
	if e != nil || sha256.Sum256(current) != a.Checkpoint {
		return nil, errLiveLab
	}
	for rev, sum := range markers {
		marker, e := os.ReadFile(filepath.Join(r.FloorDir, strconv.FormatUint(rev, 10)))
		if e != nil || !bytes.Equal(marker, sum[:]) {
			return nil, errLiveLab
		}
	}
	return results, nil
}

// Require exact historical committed evidence. Unconfirmed absence is a hard
// failure for this query, even if the gateway checkpoint contains the apply.
func VerifyRoadmapACPCommittedDecision(r RoadmapACPCommitRecoveryContext, expected acpSuccessorDecision) (RoadmapACPCommitRecovered, error) {
	rows, e := VerifyRoadmapACPCommitRecovery(r)
	if e != nil {
		return RoadmapACPCommitRecovered{}, e
	}
	for _, row := range rows {
		if row.Decision == expected && row.SourceRevision > 0 {
			return row, nil
		}
	}
	return RoadmapACPCommitRecovered{}, errLiveLab
}

// This is authenticated historical source state, not a grant or an admission
// capability. The source signs only after the verified complete-pair receipt
// and exact durable CAS have resolved the appropriate prepared/committed row.
const acpSourceWithdrawalDomain = "NBSR isolated ACP durable source withdrawal v1\x00"

type RoadmapACPSourceWithdrawalOutcome struct {
	Receipt                    RoadmapACPLineageWithdrawalReceipt
	SourceRevision, ResolvedAt uint64
	Lineage, Disposition       string
	Signature                  [64]byte
}

func validSourceWithdrawalFields(a RoadmapACPSourceWithdrawalOutcome) bool {
	d := a.Receipt.Body.Decision
	return validACPLineageDecision(d) && a.Receipt.Body.Revision == d.Revision+1 && a.Receipt.Body.Snapshot != ([32]byte{}) && a.SourceRevision > 0 && a.ResolvedAt >= d.IssuedAt && (a.Lineage == "prepared" || a.Lineage == "committed") && (a.Disposition == "terminal" || ((a.Disposition == "expired_allowed" || a.Disposition == "expired_enrolled") && a.ResolvedAt >= uint64(d.Deadline)))
}
func sourceWithdrawalBytes(a RoadmapACPSourceWithdrawalOutcome) ([]byte, error) {
	return renewalLabSigningBytes(acpSourceWithdrawalDomain, struct {
		Receipt                    RoadmapACPLineageWithdrawalReceipt
		SourceRevision, ResolvedAt uint64
		Lineage, Disposition       string
	}{a.Receipt, a.SourceRevision, a.ResolvedAt, a.Lineage, a.Disposition})
}
func SignRoadmapACPSourceWithdrawalOutcome(receipt RoadmapACPLineageWithdrawalReceipt, revision, at uint64, lineage, disposition string, key ed25519.PrivateKey) (RoadmapACPSourceWithdrawalOutcome, error) {
	a := RoadmapACPSourceWithdrawalOutcome{Receipt: receipt, SourceRevision: revision, ResolvedAt: at, Lineage: lineage, Disposition: disposition}
	if len(key) != ed25519.PrivateKeySize || !validSourceWithdrawalFields(a) {
		return RoadmapACPSourceWithdrawalOutcome{}, errLiveLab
	}
	msg, e := sourceWithdrawalBytes(a)
	if e != nil {
		return RoadmapACPSourceWithdrawalOutcome{}, e
	}
	a.Signature = [64]byte(ed25519.Sign(key, msg))
	return a, nil
}
func verifyACPSourceWithdrawalOutcome(a RoadmapACPSourceWithdrawalOutcome, expected RoadmapACPLineageWithdrawalReceipt, gateway, source [32]byte) error {
	if gateway == source || source == ([32]byte{}) || gateway == ([32]byte{}) || !validSourceWithdrawalFields(a) || a.Receipt != expected || verifyACPLineageWithdrawal(a.Receipt, expected.Body.Decision, gateway[:]) != nil {
		return errLiveLab
	}
	msg, e := sourceWithdrawalBytes(a)
	if e != nil || !ed25519.Verify(source[:], msg, a.Signature[:]) {
		return errLiveLab
	}
	return nil
}

// Immutable, bounded source-owned evidence journal; no raw grant bytes. A
// storage error does not synthesize a usable proof of terminal source state.
func PersistRoadmapACPSourceWithdrawalOutcome(dir string, a RoadmapACPSourceWithdrawalOutcome, expected RoadmapACPLineageWithdrawalReceipt, gateway, source [32]byte) error {
	if !coldOwnedDir(dir) || verifyACPSourceWithdrawalOutcome(a, expected, gateway, source) != nil {
		return errLiveLab
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) >= splitMultiMaxRevisions {
		return errLiveLab
	}
	raw, e := json.Marshal(a)
	if e != nil || len(raw) > renewalLabMaxBody {
		return errLiveLab
	}
	path := acpCommitPath(dir, expected.Body.Revision)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	n, werr := f.Write(raw)
	if n != len(raw) && werr == nil {
		werr = io.ErrShortWrite
	}
	if e = errors.Join(werr, f.Sync(), f.Close()); e != nil {
		return e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return e
		}
		if e = errors.Join(d.Sync(), d.Close()); e != nil {
			return e
		}
	}
	got, e := ReadRoadmapACPSourceWithdrawalOutcome(dir, expected, gateway, source)
	if e != nil || got != a {
		return errLiveLab
	}
	return nil
}
func ReadRoadmapACPSourceWithdrawalOutcome(dir string, expected RoadmapACPLineageWithdrawalReceipt, gateway, source [32]byte) (RoadmapACPSourceWithdrawalOutcome, error) {
	var a RoadmapACPSourceWithdrawalOutcome
	if !coldOwnedDir(dir) || !validACPLineageDecision(expected.Body.Decision) || expected.Body.Revision != expected.Body.Decision.Revision+1 {
		return a, errLiveLab
	}
	path := acpCommitPath(dir, expected.Body.Revision)
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > renewalLabMaxBody || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		return a, errLiveLab
	}
	f, e := os.Open(path)
	if e != nil {
		return a, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return a, errLiveLab
	}
	raw, e := io.ReadAll(io.LimitReader(f, renewalLabMaxBody+1))
	if e != nil || len(raw) > renewalLabMaxBody || json.Unmarshal(raw, &a) != nil {
		return a, errLiveLab
	}
	canon, e := json.Marshal(a)
	if e != nil || !bytes.Equal(raw, canon) || verifyACPSourceWithdrawalOutcome(a, expected, gateway, source) != nil {
		return a, errLiveLab
	}
	return a, nil
}

// Source-side expectation is supplied from the independent anchored CAS
// readback, not decoded from the outcome being verified. The source head is
// the caller's independently observed anchored revision; it is not inferred
// from the gateway or from any signed historical outcome file.
type RoadmapACPWithdrawalExpectation struct {
	SourceRevision, ResolvedAt uint64
	Lineage, Disposition       string
}
type RoadmapACPWithdrawalRecoveryContext struct {
	Commit                          RoadmapACPCommitRecoveryContext
	ReceiptDir, SourceWithdrawalDir string
	Receipt                         RoadmapACPLineageWithdrawalReceipt
	SourceHeadRevision              uint64
	Expected                        RoadmapACPWithdrawalExpectation
}

// Prove historical source resolution of a specific complete withdrawal at
// the independently pinned CURRENT gateway checkpoint. This is public-only
// evidence; it cannot restore a grant, authorize traffic or itself prune.
func VerifyRoadmapACPWithdrawalRecovery(r RoadmapACPWithdrawalRecoveryContext) (RoadmapACPSourceWithdrawalOutcome, error) {
	var none RoadmapACPSourceWithdrawalOutcome
	commit := r.Commit
	a := commit.Anchor
	d := r.Receipt.Body.Decision
	if r.Expected.SourceRevision == 0 || r.SourceHeadRevision < r.Expected.SourceRevision || !validACPLineageDecision(d) || r.Receipt.Body.Revision > a.Revision || r.ReceiptDir == r.SourceWithdrawalDir || !coldOwnedDir(r.ReceiptDir) || !coldOwnedDir(r.SourceWithdrawalDir) {
		return none, errLiveLab
	}
	for _, dir := range []string{commit.FloorDir, commit.CheckpointDir, commit.OutcomeDir} {
		if r.ReceiptDir == dir || r.SourceWithdrawalDir == dir {
			return none, errLiveLab
		}
	}
	entries, e := os.ReadDir(r.SourceWithdrawalDir)
	if e != nil || len(entries) > splitMultiMaxRevisions {
		return none, errLiveLab
	}
	for _, entry := range entries {
		rev, e := strconv.ParseUint(entry.Name(), 10, 64)
		if e != nil || rev == 0 || rev > a.Revision || strconv.FormatUint(rev, 10) != entry.Name() || !entry.Type().IsRegular() {
			return none, errLiveLab
		}
	}
	rows, e := VerifyRoadmapACPCommitRecovery(commit)
	if e != nil {
		return none, e
	}
	known := false
	for _, row := range rows {
		if row.SourceRevision > r.SourceHeadRevision || row.SourceRevision == r.Expected.SourceRevision {
			return none, errLiveLab
		}
		if row.Decision == d {
			known = true
			if row.SourceRevision > 0 && (r.Expected.Lineage != "committed" || row.SourceRevision >= r.Expected.SourceRevision) {
				return none, errLiveLab
			}
		} else if row.Decision.Owner == d.Owner && row.Decision.Revision > d.Revision {
			return none, errLiveLab
		}
	}
	if !known {
		return none, errLiveLab
	}
	// The exact bytes were already authenticated via the external pin in the
	// commit verifier above. Reload and hash before inspecting retired/current.
	raw, e := readColdCheckpoint(commit.CheckpointDir)
	if e != nil || sha256.Sum256(raw) != a.Checkpoint {
		return none, errLiveLab
	}
	var cp coldCheckpoint
	if json.Unmarshal(raw, &cp) != nil {
		return none, errLiveLab
	}
	retired := make(map[[32]byte]bool)
	current := make(map[[32]byte]bool)
	if coldDecodeDigests(cp.Body.Retired, retired, coldMaxDigests) != nil || coldDecodeDigests(cp.Body.Current, current, commit.Capacity) != nil || !retired[d.Request.Previous] || !retired[d.Successor] || current[d.Request.Previous] || current[d.Successor] {
		return none, errLiveLab
	}
	for _, pin := range cp.Body.RenewalPins {
		if pin.Admission.Owner == d.Owner || pin.Admission.Leaf == d.Request.Device {
			return none, errLiveLab
		}
	}
	proof, e := ReadRoadmapACPRecovery(RoadmapACPRecoveryContext{Decision: d, Pin: a.ReceiptPin, FloorRevision: a.Revision, FloorChecksum: a.Snapshot, ReceiptDir: r.ReceiptDir, FloorDir: commit.FloorDir})
	if e != nil || proof != r.Receipt {
		return none, errLiveLab
	}
	source, e := ReadRoadmapACPSourceWithdrawalOutcome(r.SourceWithdrawalDir, proof, a.ReceiptPin, commit.SourcePin)
	if e != nil || source.SourceRevision != r.Expected.SourceRevision || source.ResolvedAt != r.Expected.ResolvedAt || source.Lineage != r.Expected.Lineage || source.Disposition != r.Expected.Disposition {
		return none, errLiveLab
	}
	if !recoveryCommitFloor(commit) {
		return none, errLiveLab
	}
	latest, e := readColdCheckpoint(commit.CheckpointDir)
	if e != nil || sha256.Sum256(latest) != a.Checkpoint {
		return none, errLiveLab
	}
	marker, e := os.ReadFile(filepath.Join(commit.FloorDir, strconv.FormatUint(proof.Body.Revision, 10)))
	if e != nil || !bytes.Equal(marker, proof.Body.Snapshot[:]) {
		return none, errLiveLab
	}
	return source, nil
}

// An independently observed source CAS head is required alongside the current
// gateway pin. This is a historical evidence query, not an admission, time
// oracle, compaction permit or source-head discovery mechanism.
type RoadmapACPActiveHistoryContext struct {
	Commit             RoadmapACPCommitRecoveryContext
	Expected           acpSuccessorDecision
	SourceHeadRevision uint64
}
type RoadmapACPActiveHistory struct {
	Retired, Current           acpSuccessorDecision
	PriorDeadline, ExpiryFloor int64
	CurrentSourceRevision      uint64
}

// Establish that both old digests are retired while a later generation of
// the same owner is still pinned. Every link from generation one is checked
// against its gateway receipt and independent source CAS acknowledgement.
// An initial predecessor has no signed renewal deadline: refuse to infer it.
// A caller must separately establish trusted time >= ExpiryFloor before even
// considering retention changes. No journal, grant or authorization changes.
func VerifyRoadmapACPActiveHistory(r RoadmapACPActiveHistoryContext) (RoadmapACPActiveHistory, error) {
	var out RoadmapACPActiveHistory
	d := r.Expected
	c := r.Commit
	if r.SourceHeadRevision == 0 || !validACPLineageDecision(d) || d.Request.Generation < 2 {
		return out, errLiveLab
	}
	rows, e := VerifyRoadmapACPCommitRecovery(c)
	if e != nil {
		return out, e
	}
	raw, e := readColdCheckpoint(c.CheckpointDir)
	if e != nil || sha256.Sum256(raw) != c.Anchor.Checkpoint {
		return out, errLiveLab
	}
	var cp coldCheckpoint
	if json.Unmarshal(raw, &cp) != nil {
		return out, errLiveLab
	}
	retired, current := make(map[[32]byte]bool), make(map[[32]byte]bool)
	if coldDecodeDigests(cp.Body.Retired, retired, coldMaxDigests) != nil || coldDecodeDigests(cp.Body.Current, current, c.Capacity) != nil ||
		!retired[d.Request.Previous] || !retired[d.Successor] || current[d.Request.Previous] || current[d.Successor] {
		return out, errLiveLab
	}
	var prev acpSuccessorDecision
	var lastSource uint64
	seen := make(map[[32]byte]bool)
	for _, row := range rows {
		x := row.Decision
		if row.SourceRevision > r.SourceHeadRevision {
			return RoadmapACPActiveHistory{}, errLiveLab
		}
		if x.Owner != d.Owner {
			if x.Request.Device == d.Request.Device || x.Request.Proof == d.Request.Proof {
				return RoadmapACPActiveHistory{}, errLiveLab
			}
			continue
		}
		if row.SourceRevision == 0 || row.SourceRevision <= lastSource || x.Request.Device != d.Request.Device || x.Request.Proof != d.Request.Proof {
			return RoadmapACPActiveHistory{}, errLiveLab
		}
		if prev.Generation == 0 {
			if x.Request.Generation != 1 {
				return RoadmapACPActiveHistory{}, errLiveLab
			}
			seen[x.Request.Previous] = true
		} else if x.Request.Generation != prev.Generation || x.Request.Previous != prev.Successor || x.Deadline <= prev.Deadline ||
			x.IssuedAt < prev.IssuedAt || x.IssuedAt >= uint64(prev.Deadline) {
			return RoadmapACPActiveHistory{}, errLiveLab
		}
		if seen[x.Successor] {
			return RoadmapACPActiveHistory{}, errLiveLab
		}
		seen[x.Successor] = true
		if x == d {
			if prev.Generation == 0 {
				return RoadmapACPActiveHistory{}, errLiveLab
			}
			out.Retired = x
			out.PriorDeadline = prev.Deadline
			out.ExpiryFloor = x.Deadline
		}
		prev, lastSource = x, row.SourceRevision
	}
	if out.Retired != d || prev.Generation <= d.Generation || !current[prev.Successor] || retired[prev.Successor] {
		return RoadmapACPActiveHistory{}, errLiveLab
	}
	found := false
	for _, pin := range cp.Body.RenewalPins {
		a := pin.Admission
		if a.Owner != d.Owner {
			if a.Leaf == d.Request.Device || a.Proof == d.Request.Proof {
				return RoadmapACPActiveHistory{}, errLiveLab
			}
			continue
		}
		if found || a.Leaf != d.Request.Device || a.Proof != d.Request.Proof || a.Digest != prev.Successor || a.Expires != prev.Deadline || pin.Generation != prev.Generation {
			return RoadmapACPActiveHistory{}, errLiveLab
		}
		found = true
	}
	if !found || !recoveryCommitFloor(c) {
		return RoadmapACPActiveHistory{}, errLiveLab
	}
	latest, e := readColdCheckpoint(c.CheckpointDir)
	if e != nil || sha256.Sum256(latest) != c.Anchor.Checkpoint {
		return RoadmapACPActiveHistory{}, errLiveLab
	}
	out.Current = prev
	out.CurrentSourceRevision = lastSource
	return out, nil
}
