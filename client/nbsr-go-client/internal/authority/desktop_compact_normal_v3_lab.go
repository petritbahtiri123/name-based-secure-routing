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
	"path/filepath"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type sourceV3NormalBody struct {
	Profile, Owner   [32]byte
	Prior, Candidate sourceV3CASHead
	Request          wirepeer.RoadmapCompactV3AnchorRequest
	Anchor           []byte
	Intent           wirepeer.RoadmapCompactV3NormalIntent
}
type sourceV3NormalRecord struct {
	Body      sourceV3NormalBody
	Signature [64]byte
}

func normalV3Head(pin [32]byte, st wirepeer.RoadmapCompactV3Reservations) sourceV3CASHead {
	if st == (wirepeer.RoadmapCompactV3Reservations{}) {
		return sourceV3CASHead{}
	}
	raw, _ := json.Marshal(st)
	return sourceV3CASHead{Pin: pin, State: sha256.Sum256(raw), Revision: st.Revision}
}
func sourceV3NormalMessage(b sourceV3NormalBody) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > sourceV3PreparedMaxBytes-512 {
		return nil, ErrFloorInvalid
	}
	return append([]byte("NBSR isolated source compact normal v3\x00"), raw...), nil
}
func verifySourceV3NormalRecord(p wirepeer.RoadmapCompactV3Profile, prior sourceV3CASHead, ref sourceV3CASRef, raw []byte) (sourceV3NormalRecord, wirepeer.RoadmapCompactV3Reservations, error) {
	var z sourceV3NormalRecord
	var zero wirepeer.RoadmapCompactV3Reservations
	var r sourceV3NormalRecord
	if len(raw) == 0 || len(raw) > sourceV3PreparedMaxBytes || sha256.Sum256(raw) != ref.Record || json.Unmarshal(raw, &r) != nil {
		return z, zero, ErrFloorInvalid
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(canon, raw) {
		return z, zero, ErrFloorInvalid
	}
	profile, e := wirepeer.RoadmapCompactV3ProfilePin(p)
	b := r.Body
	msg, f := sourceV3NormalMessage(b)
	if e != nil || f != nil || b.Profile != profile || b.Owner != ref.Owner || b.Prior != prior || b.Candidate != ref.Candidate || !ed25519.Verify(p.Source[:], msg, r.Signature[:]) {
		return z, zero, ErrBindingMismatch
	}
	st, pin, e := wirepeer.VerifyRoadmapCompactV3PreparedAnchor(p, b.Request, prior.Pin, prior.Revision, b.Anchor)
	if e != nil || normalV3Head(pin, st) != ref.Candidate {
		return z, zero, ErrFloorInvalid
	}
	return r, st, nil
}
func (s *desktopMultiPolicyStore) checkSourceV3Normal(ctx context.Context, intent wirepeer.RoadmapCompactV3NormalIntent) error {
	ack := intent.ACK
	f, e := s.floor.Load(ctx, s.floor.sourceOperator, s.floor.profile)
	if e != nil || uint64(f.Generation) != ack.SourceRevision || [32]byte(f.Checkpoint) != intent.Head.Floor.Checkpoint || !bytes.Equal(f.SignedEvidence, intent.Head.Floor.SignedEvidence) {
		return ErrFloorInvalid
	}
	st, e := s.readMulti(f)
	if e != nil || st.ClockInvalid {
		return ErrFloorInvalid
	}
	proof := ack.Proof.Body
	if proof.ACP == nil {
		return ErrBindingMismatch
	}
	for _, row := range st.Rows {
		if row.Device.ID == proof.ACP.Owner && row.Phase == desktopPolicyIssued && !row.RevokeIntent && row.Prepared == nil && row.PreviousDigest != nil &&
			row.GrantDigest == proof.Successor && *row.PreviousDigest == proof.Request.Previous && row.effectiveLeaseGeneration() == proof.Generation && row.IssuedUntil == uint64(proof.Deadline) && uint64(row.Revision) == ack.SourceRevision {
			return nil
		}
	}
	return ErrBindingMismatch
}
func (s *desktopMultiPolicyStore) prepareSourceV3Normal(ctx context.Context, j sourceV3CAS, expected [32]byte, p wirepeer.RoadmapCompactV3Profile, prior wirepeer.RoadmapCompactV3Reservations, priorPin [32]byte, request wirepeer.RoadmapCompactV3AnchorRequest, anchor []byte, intent wirepeer.RoadmapCompactV3NormalIntent, recovery ...wirepeer.RoadmapCompactV3RecoveryContext) (pin [32]byte, ref sourceV3CASRef, e error) {
	if len(recovery) > 1 || (len(recovery) == 1 && recovery[0].Expected != priorPin) {
		return pin, ref, ErrBindingMismatch
	}
	want, owner, e := wirepeer.PreviewRoadmapCompactV3Normal(p, prior, intent, recovery...)
	if e != nil {
		return pin, ref, e
	}
	actual, candidate, e := wirepeer.VerifyRoadmapCompactV3PreparedAnchor(p, request, priorPin, prior.Revision, anchor)
	if e != nil || actual != want {
		return pin, ref, ErrBindingMismatch
	}
	profile, e := wirepeer.RoadmapCompactV3ProfilePin(p)
	if e != nil || j.profile != profile || j.source != p.Source || p.Source != s.pin || p.Scope != s.scope || !desktopPolicyRootSeparated(j.dir, filepath.Dir(s.statePath)) || !desktopPolicyRootSeparated(j.dir, filepath.Dir(s.floor.path)) {
		return pin, ref, ErrBindingMismatch
	}
	priorHead := normalV3Head(priorPin, prior)
	b := sourceV3NormalBody{Profile: profile, Owner: owner, Prior: priorHead, Candidate: normalV3Head(candidate, actual), Request: request, Anchor: bytes.Clone(anchor), Intent: intent}
	e = s.withStateLock(ctx, func() error {
		if e := s.checkSourceV3Normal(ctx, intent); e != nil {
			return e
		}
		msg, e := sourceV3NormalMessage(b)
		if e != nil {
			return e
		}
		sig, e := s.signer.Sign(rand.Reader, msg, crypto.Hash(0))
		if e != nil || len(sig) != 64 {
			return ErrFloorInvalid
		}
		raw, e := json.Marshal(sourceV3NormalRecord{Body: b, Signature: [64]byte(sig)})
		if e != nil || len(raw) > sourceV3PreparedMaxBytes {
			return ErrFloorInvalid
		}
		ref = sourceV3CASRef{Owner: owner, Record: sha256.Sum256(raw), Candidate: b.Candidate}
		if _, _, e = verifySourceV3NormalRecord(p, priorHead, ref, raw); e != nil {
			return e
		}
		if expected == ([32]byte{}) {
			if priorHead != (sourceV3CASHead{}) {
				return ErrBindingMismatch
			}
			pin, e = j.initPending(ctx, ref, raw)
		} else {
			old, e := j.read(expected)
			if e != nil || old.Body.Accepted != priorHead {
				return ErrFloorInvalid
			}
			pin, e = j.prepare(ctx, expected, ref, raw)
			if e != nil {
				return e
			}
		}
		return e
	})
	if e != nil {
		return [32]byte{}, sourceV3CASRef{}, e
	}
	return
}
func (s *desktopMultiPolicyStore) confirmSourceV3Normal(ctx context.Context, j sourceV3CAS, expected [32]byte, old, next wirepeer.RoadmapCompactV3RecoveryContext, st wirepeer.RoadmapCompactV3Reservations) ([32]byte, error) {
	var zero [32]byte
	if old.Profile != next.Profile || !desktopPolicyRootSeparated(j.dir, next.CheckpointDir) || !desktopPolicyRootSeparated(j.dir, next.AnchorDir) {
		return zero, ErrBindingMismatch
	}
	state, e := j.read(expected)
	if e != nil {
		return zero, e
	}
	b := state.Body
	if b.Accepted.Pin != old.Expected || b.PendingSlot == 0 || b.Pending.Candidate != normalV3Head(next.Expected, st) {
		return zero, ErrBindingMismatch
	}
	raw, e := j.readSlot(b.PendingSlot, b.Pending.Record)
	if e != nil {
		return zero, e
	}
	record, want, e := verifySourceV3NormalRecord(next.Profile, b.Accepted, b.Pending, raw)
	if e != nil || want != st {
		return zero, ErrBindingMismatch
	}
	got, e := wirepeer.ReadRoadmapCompactV3Promotion(next)
	if e != nil || got != st {
		return zero, ErrFloorInvalid
	}
	if _, e = wirepeer.ReadRoadmapCompactV3Promotion(old); e == nil {
		return zero, ErrFloorInvalid
	}
	var pin [32]byte
	e = s.withStateLock(ctx, func() error {
		if e := s.checkSourceV3Normal(ctx, record.Body.Intent); e != nil {
			return e
		}
		var err error
		pin, err = j.confirm(ctx, expected, b.Pending, normalV3Head(next.Expected, st))
		return err
	})
	if e != nil {
		return zero, e
	}
	return pin, nil
}

// Explicit lost-confirmation recovery from the exact externally pinned source
// journal. No candidate pin is inferred from gateway disk; an accepted last
// record permits only a read-only retry of that same confirmation.
func verifySourceV3NormalRecovery(j sourceV3CAS, expected [32]byte, old wirepeer.RoadmapCompactV3RecoveryContext) (wirepeer.RoadmapCompactV3RecoveryContext, wirepeer.RoadmapCompactV3Reservations, bool, error) {
	var z wirepeer.RoadmapCompactV3RecoveryContext
	var zero wirepeer.RoadmapCompactV3Reservations
	rec, e := j.read(expected)
	if e != nil {
		return z, zero, false, e
	}
	b := rec.Body
	pending := b.PendingSlot != 0
	ref, slot := b.Pending, b.PendingSlot
	prior := b.Accepted
	if !pending {
		ref, slot = b.Last, b.LastSlot
	}
	raw, e := j.readSlot(slot, ref.Record)
	if e != nil {
		return z, zero, false, e
	}
	if !pending {
		var envelope sourceV3NormalRecord
		if json.Unmarshal(raw, &envelope) != nil {
			return z, zero, false, ErrFloorInvalid
		}
		prior = envelope.Body.Prior
		if b.Accepted != ref.Candidate {
			return z, zero, false, ErrFloorInvalid
		}
	}
	if prior.Pin != old.Expected {
		return z, zero, false, ErrBindingMismatch
	}
	_, want, e := verifySourceV3NormalRecord(old.Profile, prior, ref, raw)
	if e != nil {
		return z, zero, false, e
	}
	next := old
	next.Expected = ref.Candidate.Pin
	if _, e = wirepeer.ReadRoadmapCompactV3Promotion(old); e == nil {
		return z, zero, false, ErrFloorInvalid
	}
	got, e := wirepeer.ReadRoadmapCompactV3Promotion(next)
	if e != nil || got != want {
		return z, zero, false, ErrFloorInvalid
	}
	return next, got, pending, nil
}
func (s *desktopMultiPolicyStore) recoverSourceV3Normal(ctx context.Context, j sourceV3CAS, expected [32]byte, old wirepeer.RoadmapCompactV3RecoveryContext) ([32]byte, wirepeer.RoadmapCompactV3RecoveryContext, wirepeer.RoadmapCompactV3Reservations, error) {
	var z [32]byte
	var zr wirepeer.RoadmapCompactV3RecoveryContext
	var zs wirepeer.RoadmapCompactV3Reservations
	if ctx == nil || ctx.Err() != nil {
		return z, zr, zs, ErrFloorInvalid
	}
	next, st, pending, e := verifySourceV3NormalRecovery(j, expected, old)
	if e != nil || ctx.Err() != nil {
		return z, zr, zs, ErrFloorInvalid
	}
	if !pending {
		return expected, next, st, nil
	}
	pin, e := s.confirmSourceV3Normal(ctx, j, expected, old, next, st)
	if e != nil {
		return z, zr, zs, e
	}
	return pin, next, st, nil
}
