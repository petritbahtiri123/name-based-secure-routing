//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"path/filepath"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Same two-slot source journal as normal genesis, reserve and promote.
// A retirement record cannot introduce another source-owned history.
func (s *desktopMultiPolicyStore) prepareSourceV3RetireCAS(ctx context.Context, j sourceV3CAS, expected [32]byte, x wirepeer.RoadmapCompactV3RetirementContext, raw []byte, proof wirepeer.RoadmapCompactV3RetirementProof, req wirepeer.RoadmapCompactV3AnchorRequest, anchor []byte) ([32]byte, error) {
	var z [32]byte
	p := x.Gateway.Profile
	profile, e := wirepeer.RoadmapCompactV3ProfilePin(p)
	if e != nil || profile != j.profile || j.source != p.Source || p.Source != s.pin || p.Scope != s.scope || p.SourceOperator != s.floor.sourceOperator || p.SourceProfile != s.floor.profile ||
		!desktopPolicyRootSeparated(j.dir, filepath.Dir(s.statePath)) || !desktopPolicyRootSeparated(j.dir, filepath.Dir(s.floor.path)) ||
		!desktopPolicyRootSeparated(j.dir, x.Gateway.CheckpointDir) || !desktopPolicyRootSeparated(j.dir, x.Gateway.AnchorDir) {
		return z, ErrBindingMismatch
	}
	prior, e := wirepeer.ReadRoadmapCompactV3Promotion(x.Gateway)
	if e != nil {
		return z, e
	}
	want, e := wirepeer.PreviewRoadmapCompactV3Retirement(x, raw, proof)
	if e != nil {
		return z, e
	}
	actual, candidate, e := wirepeer.VerifyRoadmapCompactV3PreparedAnchor(p, req, x.Gateway.Expected, prior.Revision, anchor)
	if e != nil || actual != want {
		return z, ErrBindingMismatch
	}
	b := sourceV3PreparedBody{Profile: p, Prior: x.Gateway.Expected, Candidate: candidate, Owner: x.Owner, PriorRevision: prior.Revision, Request: req, Anchor: bytes.Clone(anchor), Proof: proof, Head: x.Source, Challenge: x.Challenge, Readback: bytes.Clone(raw)}
	var pin [32]byte
	e = s.withStateLock(ctx, func() error {
		if e := s.checkSourceV3PreparedRow(ctx, b); e != nil {
			return e
		}
		journal, e := j.read(expected)
		if e != nil || journal.Body.Accepted != normalV3Head(x.Gateway.Expected, prior) || journal.Body.PendingSlot != 0 {
			return ErrFloorInvalid
		}
		msg, e := sourceV3PreparedSigningBytes(b)
		if e != nil {
			return e
		}
		sig, e := s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if e != nil || len(sig) != 64 {
			return ErrFloorInvalid
		}
		r := sourceV3PreparedRecord{Body: b, Signature: [64]byte(sig)}
		if _, e = validSourceV3PreparedRecord(r, p, b.Owner, b.Prior, b.Head.Pin, b.PriorRevision); e != nil {
			return e
		}
		payload, e := json.Marshal(r)
		if e != nil || len(payload) > sourceV3PreparedMaxBytes {
			return ErrFloorInvalid
		}
		ref := sourceV3CASRef{Owner: b.Owner, Record: sha256.Sum256(payload), Candidate: normalV3Head(candidate, actual)}
		pin, e = j.prepare(ctx, expected, ref, payload)
		return e
	})
	if e != nil {
		return z, e
	}
	return pin, nil
}

// Public-only readback of a pending retirement. The only possible next
// gateway pin comes from the externally pinned signed source journal.
func verifySourceV3RetireCAS(j sourceV3CAS, expected [32]byte, old wirepeer.RoadmapCompactV3RecoveryContext) (sourceV3PreparedRecord, wirepeer.RoadmapCompactV3Reservations, error) {
	var z sourceV3PreparedRecord
	var zero wirepeer.RoadmapCompactV3Reservations
	signed, e := j.read(expected)
	if e != nil {
		return z, zero, e
	}
	b := signed.Body
	if b.Accepted.Pin != old.Expected || b.PendingSlot == 0 {
		return z, zero, ErrBindingMismatch
	}
	payload, e := j.readSlot(b.PendingSlot, b.Pending.Record)
	if e != nil {
		return z, zero, e
	}
	var r sourceV3PreparedRecord
	if json.Unmarshal(payload, &r) != nil {
		return z, zero, ErrFloorInvalid
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(canon, payload) {
		return z, zero, ErrFloorInvalid
	}
	want, e := validSourceV3PreparedRecord(r, old.Profile, b.Pending.Owner, old.Expected, r.Body.Head.Pin, b.Accepted.Revision)
	if e != nil || normalV3Head(r.Body.Candidate, want) != b.Pending.Candidate {
		return z, zero, ErrFloorInvalid
	}
	next := old
	next.Expected = r.Body.Candidate
	if _, e = wirepeer.ReadRoadmapCompactV3Promotion(old); e == nil {
		return z, zero, ErrFloorInvalid
	}
	got, e := wirepeer.ReadRoadmapCompactV3Promotion(next)
	if e != nil || got != want || wirepeer.VerifyRoadmapCompactV3PublishedRetirement(next, r.Body.Proof) != nil {
		return z, zero, ErrFloorInvalid
	}
	return r, got, nil
}
func (s *desktopMultiPolicyStore) confirmSourceV3RetireCAS(ctx context.Context, j sourceV3CAS, expected [32]byte, old wirepeer.RoadmapCompactV3RecoveryContext) ([32]byte, sourceV3PreparedRecord, wirepeer.RoadmapCompactV3Reservations, error) {
	var z [32]byte
	var rec sourceV3PreparedRecord
	var zero wirepeer.RoadmapCompactV3Reservations
	if ctx == nil || ctx.Err() != nil || !desktopPolicyRootSeparated(j.dir, old.CheckpointDir) || !desktopPolicyRootSeparated(j.dir, old.AnchorDir) || !desktopPolicyRootSeparated(j.dir, filepath.Dir(s.statePath)) || !desktopPolicyRootSeparated(j.dir, filepath.Dir(s.floor.path)) {
		return z, rec, zero, ErrBindingMismatch
	}
	r, st, e := verifySourceV3RetireCAS(j, expected, old)
	if e != nil {
		return z, rec, zero, e
	}
	var pin [32]byte
	e = s.withStateLock(ctx, func() error {
		if e := s.checkSourceV3PreparedRow(ctx, r.Body); e != nil {
			return e
		}
		journal, e := j.read(expected)
		if e != nil || journal.Body.Pending.Candidate != normalV3Head(r.Body.Candidate, st) {
			return ErrFloorInvalid
		}
		pin, e = j.confirm(ctx, expected, journal.Body.Pending, normalV3Head(r.Body.Candidate, st))
		return e
	})
	if e != nil {
		return z, rec, zero, e
	}
	return pin, r, st, nil
}
