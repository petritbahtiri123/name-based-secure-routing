//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

const sourceV3PreparedMaxBytes = 64 << 10

// One create-only record per commissioned owner in this initial lab proof
// (2-4 owners). A future repeated-retirement source CAS must rotate only a
// verified confirmed slot, not overwrite uncertain pending evidence.
type sourceV3PreparedBody struct {
	Profile                 wirepeer.RoadmapCompactV3Profile
	Prior, Candidate, Owner [32]byte
	PriorRevision           uint64
	Request                 wirepeer.RoadmapCompactV3AnchorRequest
	Anchor                  []byte
	Proof                   wirepeer.RoadmapCompactV3RetirementProof
	Head                    wirepeer.RoadmapACPRetentionHeadV2
	Challenge               wirepeer.RoadmapACPRetentionChallengeV2
	Readback                []byte
}
type sourceV3PreparedRecord struct {
	Body      sourceV3PreparedBody
	Signature [64]byte
}

func sourceV3PreparedSigningBytes(b sourceV3PreparedBody) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > sourceV3PreparedMaxBytes-512 {
		return nil, ErrFloorInvalid
	}
	return append([]byte("NBSR source isolated prepared retirement v3\x00"), raw...), nil
}
func sourceV3PreparedPath(dir string, owner [32]byte) string {
	return filepath.Join(dir, fmt.Sprintf("%x.prepared-v3", owner))
}
func sourceV3PreparedDirOK(dir string, p wirepeer.RoadmapCompactV3Profile) bool {
	if _, e := wirepeer.RoadmapCompactV3ProfilePin(p); e != nil {
		return false
	}
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || validateLocalOperatorDirectory(dir) != nil {
		return false
	}
	d, e := os.Open(dir)
	if e != nil {
		return false
	}
	rows, e := d.ReadDir(len(p.Owners) + 1)
	ce := d.Close()
	if (e != nil && e != io.EOF) || ce != nil || len(rows) > int(p.OwnerCount) {
		return false
	}
	for _, r := range rows {
		found := false
		for _, id := range p.Owners[:p.OwnerCount] {
			if r.Name() == filepath.Base(sourceV3PreparedPath(dir, id)) {
				found = true
			}
		}
		if !found || !r.Type().IsRegular() {
			return false
		}
	}
	return true
}
func validSourceV3PreparedRecord(r sourceV3PreparedRecord, p wirepeer.RoadmapCompactV3Profile, owner, prior, sourceHead [32]byte, priorRev uint64) (wirepeer.RoadmapCompactV3Reservations, error) {
	var zero wirepeer.RoadmapCompactV3Reservations
	b := r.Body
	pin, e := wirepeer.RoadmapCompactV3ProfilePin(p)
	if e != nil || b.Profile != p || b.Owner != owner || owner == ([32]byte{}) || b.Prior != prior || prior == ([32]byte{}) || b.PriorRevision != priorRev || priorRev == 0 || b.Head.Pin != sourceHead || sourceHead == ([32]byte{}) ||
		b.Proof.Body.Profile != pin || b.Proof.Body.Owner != owner || b.Proof.Body.GatewayHead != prior || b.Proof.Body.GatewayRevision != priorRev || b.Proof.Body.SourceHead != sourceHead || b.Proof.Body.SourceRevision != b.Head.Floor.Generation || b.Proof.Body.SourceCheckpoint != b.Head.Floor.Checkpoint ||
		b.Proof.Body.Nonce != b.Challenge.Nonce || b.Proof.Body.ReadbackHash != sha256.Sum256(b.Readback) {
		return zero, ErrBindingMismatch
	}
	msg, e := sourceV3PreparedSigningBytes(b)
	if e != nil || !ed25519.Verify(p.Source[:], msg, r.Signature[:]) {
		return zero, ErrFloorInvalid
	}
	pm, e := wirepeer.RoadmapCompactV3RetirementSigningBytes(b.Proof.Body)
	if e != nil || !ed25519.Verify(p.Source[:], pm, b.Proof.Signature[:]) {
		return zero, ErrFloorInvalid
	}
	c := wirepeer.RoadmapACPRetentionConfigV2{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source, AnchorPin: p.Anchor, ClockPin: p.Clock}
	clock, e := wirepeer.VerifyRoadmapACPRetentionV2(c, b.Head, b.Head.Floor.Generation, b.Challenge, b.Readback, wirepeer.RoadmapACPRetentionClockFloorV2{})
	if e != nil || clock != b.Proof.Body.Clock {
		return zero, ErrFloorInvalid
	}
	st, candidate, e := wirepeer.VerifyRoadmapCompactV3PreparedAnchor(p, b.Request, prior, priorRev, b.Anchor)
	if e != nil || candidate != b.Candidate || st.Revision != priorRev+1 || st.RetirementSourceFloor != b.Proof.Body.SourceRevision || st.RetirementClockFloor != clock || st.Replay.Count == 0 {
		return zero, ErrFloorInvalid
	}
	return st, nil
}
func readSourceV3Prepared(dir string, p wirepeer.RoadmapCompactV3Profile, owner, prior, sourceHead, expected [32]byte, priorRev uint64) (sourceV3PreparedRecord, error) {
	var zero sourceV3PreparedRecord
	if _, e := wirepeer.RoadmapCompactV3ProfilePin(p); e != nil || expected == ([32]byte{}) || !sourceV3PreparedDirOK(dir, p) {
		return zero, ErrStoragePathRejected
	}
	raw, found, e := readEnrollmentStateBlob(sourceV3PreparedPath(dir, owner))
	if e != nil || !found || len(raw) > sourceV3PreparedMaxBytes || sha256.Sum256(raw) != expected {
		return zero, ErrFloorInvalid
	}
	var r sourceV3PreparedRecord
	if json.Unmarshal(raw, &r) != nil {
		return zero, ErrFloorInvalid
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canon) {
		return zero, ErrFloorInvalid
	}
	if _, e = validSourceV3PreparedRecord(r, p, owner, prior, sourceHead, priorRev); e != nil {
		return zero, e
	}
	return r, nil
}
func sourceV3RetirementRowMatches(row desktopMultiPolicyRow, b wirepeer.RoadmapCompactV3RetirementBody) bool {
	return row.Device.ID == b.Owner && row.Phase == desktopPolicyIssued && !row.RevokeIntent && row.Prepared == nil && row.PreviousDigest != nil &&
		row.GrantDigest == b.Current && *row.PreviousDigest == b.CurrentPrior && row.effectiveLeaseGeneration() == b.CurrentGeneration &&
		row.IssuedUntil == b.CurrentDeadline && uint64(row.Revision) == b.SourceRowRevision && b.Clock.Upper < row.EntitlementUntil && b.Clock.Upper < row.Device.CredentialExpiresAt &&
		!row.hasGrantDigest(b.Prior) && !row.hasGrantDigest(b.Successor)
}
func (s *desktopMultiPolicyStore) checkSourceV3PreparedRow(ctx context.Context, b sourceV3PreparedBody) error {
	f, e := s.floor.Load(ctx, s.floor.sourceOperator, s.floor.profile)
	if e != nil || uint64(f.Generation) != b.Proof.Body.SourceRevision || [32]byte(f.Checkpoint) != b.Proof.Body.SourceCheckpoint || !bytes.Equal(f.SignedEvidence, b.Head.Floor.SignedEvidence) {
		return ErrFloorInvalid
	}
	st, e := s.readMulti(f)
	if e != nil || st.ClockInvalid || st.ObservedAt > b.Proof.Body.Clock.Upper {
		return ErrFloorInvalid
	}
	for _, row := range st.Rows {
		if sourceV3RetirementRowMatches(row, b.Proof.Body) {
			return nil
		}
	}
	return ErrBindingMismatch
}
func (s *desktopMultiPolicyStore) sourceV3PreparedConfigOK(dir string, p wirepeer.RoadmapCompactV3Profile) bool {
	return s != nil && p.Scope == s.scope && p.Source == s.pin && p.SourceOperator == s.floor.sourceOperator && p.SourceProfile == s.floor.profile &&
		desktopPolicyRootSeparated(dir, filepath.Dir(s.statePath)) && desktopPolicyRootSeparated(dir, filepath.Dir(s.floor.path)) && sourceV3PreparedDirOK(dir, p)
}
func (s *desktopMultiPolicyStore) persistSourceV3Prepared(ctx context.Context, dir string, x wirepeer.RoadmapCompactV3RetirementContext, raw []byte, proof wirepeer.RoadmapCompactV3RetirementProof, r wirepeer.RoadmapCompactV3AnchorRequest, anchor []byte, prior, sourceHead [32]byte, priorRev uint64) ([32]byte, error) {
	var zero [32]byte
	p := x.Gateway.Profile
	if ctx == nil || ctx.Err() != nil || !s.sourceV3PreparedConfigOK(dir, p) || x.Gateway.Expected != prior || x.Source.Pin != sourceHead ||
		!desktopPolicyRootSeparated(dir, x.Gateway.CheckpointDir) || !desktopPolicyRootSeparated(dir, x.Gateway.AnchorDir) {
		return zero, ErrBindingMismatch
	}
	want, e := wirepeer.PreviewRoadmapCompactV3Retirement(x, raw, proof)
	if e != nil {
		return zero, e
	}
	got, candidate, e := wirepeer.VerifyRoadmapCompactV3PreparedAnchor(p, r, prior, priorRev, anchor)
	if e != nil || got != want {
		return zero, ErrBindingMismatch
	}
	b := sourceV3PreparedBody{Profile: p, Prior: prior, Candidate: candidate, Owner: x.Owner, PriorRevision: priorRev, Request: r, Anchor: bytes.Clone(anchor), Proof: proof, Head: x.Source, Challenge: x.Challenge, Readback: bytes.Clone(raw)}
	var expected [32]byte
	e = s.withStateLock(ctx, func() error {
		if e := s.checkSourceV3PreparedRow(ctx, b); e != nil {
			return e
		}
		msg, e := sourceV3PreparedSigningBytes(b)
		if e != nil {
			return e
		}
		sig, e := s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if e != nil || len(sig) != 64 {
			return ErrFloorInvalid
		}
		record := sourceV3PreparedRecord{Body: b, Signature: [64]byte(sig)}
		if _, e = validSourceV3PreparedRecord(record, p, x.Owner, prior, sourceHead, priorRev); e != nil {
			return e
		}
		wire, e := json.Marshal(record)
		if e != nil || len(wire) > sourceV3PreparedMaxBytes || ctx.Err() != nil {
			return ErrFloorInvalid
		}
		if e = writeEnrollmentStateIntegrityBlobAtomically(sourceV3PreparedPath(dir, x.Owner), wire); e != nil {
			return e
		}
		expected = sha256.Sum256(wire)
		_, e = readSourceV3Prepared(dir, p, x.Owner, prior, sourceHead, expected, priorRev)
		return e
	})
	if e != nil {
		return zero, e
	}
	return expected, nil
}

// Public-only recovery cannot derive a new authority pin from mutable disk.
// A separately expected prepared record authorizes reading only the exact
// candidate it contains, not granting or reviving a session.
func verifySourceV3PreparedPublished(dir string, old wirepeer.RoadmapCompactV3RecoveryContext, owner, sourceHead, pending [32]byte, priorRev uint64) (sourceV3PreparedRecord, wirepeer.RoadmapCompactV3Reservations, error) {
	var z sourceV3PreparedRecord
	var zero wirepeer.RoadmapCompactV3Reservations
	r, e := readSourceV3Prepared(dir, old.Profile, owner, old.Expected, sourceHead, pending, priorRev)
	if e != nil {
		return z, zero, e
	}
	want, e := validSourceV3PreparedRecord(r, old.Profile, owner, old.Expected, sourceHead, priorRev)
	if e != nil {
		return z, zero, e
	}
	candidate := old
	candidate.Expected = r.Body.Candidate
	got, e := wirepeer.ReadRoadmapCompactV3Promotion(candidate)
	if e != nil || got != want || wirepeer.VerifyRoadmapCompactV3PublishedRetirement(candidate, r.Body.Proof) != nil {
		return z, zero, ErrFloorInvalid
	}
	return r, got, nil
}
func (s *desktopMultiPolicyStore) recoverSourceV3Prepared(ctx context.Context, dir string, old wirepeer.RoadmapCompactV3RecoveryContext, owner, sourceHead, pending [32]byte, priorRev uint64) (sourceV3PreparedRecord, wirepeer.RoadmapCompactV3Reservations, error) {
	var z sourceV3PreparedRecord
	var zero wirepeer.RoadmapCompactV3Reservations
	if ctx == nil || ctx.Err() != nil || !s.sourceV3PreparedConfigOK(dir, old.Profile) {
		return z, zero, ErrBindingMismatch
	}
	r, st, e := verifySourceV3PreparedPublished(dir, old, owner, sourceHead, pending, priorRev)
	if e != nil {
		return z, zero, e
	}
	e = s.withStateLock(ctx, func() error { return s.checkSourceV3PreparedRow(ctx, r.Body) })
	if e != nil || ctx.Err() != nil {
		return z, zero, ErrFloorInvalid
	}
	return r, st, nil
}
