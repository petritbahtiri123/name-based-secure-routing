//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"time"
)

const authorityV3CommissionDomain = "NBSR isolated authority commissioned roster v3\x00"
const authorityV3FirstGrantDomain = "NBSR isolated authority first grant v3\x00"
const authorityV3MaxEntitlementSeconds = 8 * 60 * 60

type authorityV3CommissionBody struct {
	Profile [32]byte
	Floor   RoadmapACPRetentionFloorV2
}
type authorityV3Commission struct {
	Body      authorityV3CommissionBody
	Signature [64]byte
}
type authorityV3FirstGrantBody struct {
	Profile, Prior, PriorSourceCheckpoint [32]byte
	Revision, PriorSourceFloor            uint64
	Row                                   authorityV3Row
	IssuedAt, CredentialUntil             int64
	Floor                                 RoadmapACPRetentionFloorV2
}
type authorityV3FirstGrant struct {
	Body      authorityV3FirstGrantBody
	Signature [64]byte
}

// Do not export the source private key to the gateway or require its raw
// bytes. Verify both the pinned public key and the produced signature.
func authorityV3ProtectedSourceSign(domain string, v any, key crypto.Signer, pin [32]byte) ([64]byte, error) {
	var zero [64]byte
	if key == nil || pin == ([32]byte{}) {
		return zero, errLiveLab
	}
	rv := reflect.ValueOf(key)
	switch rv.Kind() {
	case reflect.Ptr, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		if rv.IsNil() {
			return zero, errLiveLab
		}
	}
	if k, ok := key.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return zero, errLiveLab
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || [32]byte(pub) != pin {
		return zero, errLiveLab
	}
	msg, e := authorityV3Bytes(domain, v, renewalLabMaxBody)
	if e != nil {
		return zero, e
	}
	sig, e := key.Sign(rand.Reader, msg, crypto.Hash(0))
	if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pin[:], msg, sig) {
		return zero, errLiveLab
	}
	return [64]byte(sig), nil
}

// A source-role roster attests the exact immutable, independently verified
// owner set. It creates no device binding, grant or session.
func signAuthorityV3Commission(p compactRetentionProfileV3, f RoadmapACPRetentionFloorV2, key crypto.Signer) (authorityV3Commission, error) {
	pin, e := authorityV3ProfilePin(p)
	if e != nil || p.Version != authorityV3CommissionedProfileName || !authorityV3FloorOK(p, f) {
		return authorityV3Commission{}, errLiveLab
	}
	b := authorityV3CommissionBody{Profile: pin, Floor: f}
	sig, e := authorityV3ProtectedSourceSign(authorityV3CommissionDomain, b, key, p.Source)
	return authorityV3Commission{b, sig}, e
}
func (s authorityV3Store) provisionCommissioned(p compactRetentionProfileV3, c authorityV3Commission, f RoadmapACPRetentionFloorV2, key ed25519.PrivateKey) (pin [32]byte, e error) {
	e = s.lock(func() error {
		profile, e := authorityV3ProfilePin(p)
		if e != nil || p.Version != authorityV3CommissionedProfileName || !s.inventory(true, true) || c.Body.Profile != profile || !authorityV3FloorOK(p, f) || !authorityV3SameFloor(c.Body.Floor, f) || !authorityV3Verify(authorityV3CommissionDomain, c.Body, c.Signature, p.Source, renewalLabMaxBody) {
			return errLiveLab
		}
		st := authorityV3State{wide: true, Profile: profile, Revision: 1, SourceFloor: f.Generation, SourceCheckpoint: f.Checkpoint}
		for i := 0; i < int(p.OwnerCount); i++ {
			st.WideRows[i] = authorityV3Row{Owner: p.WideOwners[i]}
		}
		pin, e = s.publish(p, st, key)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}

// Validate a single owner activation against the exact prior snapshot. This
// does not itself verify an ACP artifact or perform source enrollment; the
// source role may sign only after checking its durable issued enrollment row,
// and the later gateway activation must independently verify the exact wire.
func authorityV3FirstGrantOK(p compactRetentionProfileV3, st authorityV3State, prior [32]byte, b authorityV3FirstGrantBody, f RoadmapACPRetentionFloorV2, now int64) bool {
	i := authorityV3Index(p, b.Row.Owner)
	next, ok := compactRevisionAdvance(st.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, false)
	r := b.Row
	if p.Version != authorityV3CommissionedProfileName || !authorityV3StateValid(p, st) || i < 0 || !ok || prior == ([32]byte{}) || b.Profile != st.Profile || b.Prior != prior || b.Revision != next ||
		b.PriorSourceFloor != st.SourceFloor || b.PriorSourceCheckpoint != st.SourceCheckpoint || !authorityV3FloorOK(p, f) || !authorityV3SameFloor(b.Floor, f) || f.Generation <= st.SourceFloor || f.Checkpoint == st.SourceCheckpoint ||
		!authorityV3Placeholder(p, st.rows()[i]) || st.rows()[i].Terminal || !authorityV3RowValid(r) || r.Generation != 1 || r.Terminal || r.Pending != (acpSuccessorDecision{}) || r.LastApplied != ([32]byte{}) || r.Binding != ([32]byte{}) || r.Session != ([16]byte{}) || r.Channel != ([16]byte{}) ||
		b.IssuedAt <= 0 || now < b.IssuedAt || now >= r.Deadline || r.Deadline <= b.IssuedAt || r.Deadline-b.IssuedAt > int64(splitMultiMaxGrantTTL/time.Second) || r.HardDeadline-b.IssuedAt > authorityV3MaxEntitlementSeconds || b.CredentialUntil < r.HardDeadline || uint64(b.CredentialUntil) > roadmapRetentionV2MaxUnix {
		return false
	}
	for _, existing := range st.rows() {
		if existing.Pending != (acpSuccessorDecision{}) || existing.Device == r.Device || existing.Proof == r.Proof {
			return false
		}
	}
	for at := 0; at < len(st.Replay); at += authorityV3ReplayWidth {
		if bytes.Equal(st.Replay[at+17:at+49], r.Current[:]) {
			return false
		}
	}
	return true
}
func signAuthorityV3FirstGrant(p compactRetentionProfileV3, prior [32]byte, st authorityV3State, r authorityV3Row, f RoadmapACPRetentionFloorV2, issuedAt, credentialUntil int64, key crypto.Signer) (authorityV3FirstGrant, error) {
	b := authorityV3FirstGrantBody{Profile: st.Profile, Prior: prior, PriorSourceCheckpoint: st.SourceCheckpoint, Revision: st.Revision + 1, PriorSourceFloor: st.SourceFloor, Row: r, IssuedAt: issuedAt, CredentialUntil: credentialUntil, Floor: f}
	if !authorityV3FirstGrantOK(p, st, prior, b, f, issuedAt) {
		return authorityV3FirstGrant{}, errLiveLab
	}
	sig, e := authorityV3ProtectedSourceSign(authorityV3FirstGrantDomain, b, key, p.Source)
	return authorityV3FirstGrant{b, sig}, e
}
func (s authorityV3Store) issueCommissioned(p compactRetentionProfileV3, prior [32]byte, grant authorityV3FirstGrant, f RoadmapACPRetentionFloorV2, now int64, key ed25519.PrivateKey) (pin [32]byte, e error) {
	e = s.lock(func() error {
		st, e := s.read(p, prior)
		b := grant.Body
		if e != nil || !authorityV3FirstGrantOK(p, st, prior, b, f, now) || !authorityV3Verify(authorityV3FirstGrantDomain, b, grant.Signature, p.Source, renewalLabMaxBody) {
			return errLiveLab
		}
		i := authorityV3Index(p, b.Row.Owner)
		st.WideRows[i] = b.Row
		st.Replay = authorityV3ReplayAppend(st.Replay, i, [16]byte{}, b.Row.Current)
		st.Previous, st.Revision = prior, b.Revision
		st.SourceFloor, st.SourceCheckpoint = f.Generation, f.Checkpoint
		pin, e = s.publish(p, st, key)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}

// The isolated source role verifies the prior externally supplied gateway pin
// and its previously acknowledged source floor before signing a first grant.
const RoadmapAuthorityV3CommissionedProfileName = authorityV3CommissionedProfileName

type RoadmapAuthorityV3Commission = authorityV3Commission
type RoadmapAuthorityV3FirstGrant = authorityV3FirstGrant

func SignRoadmapAuthorityV3Commission(p RoadmapAuthorityV3Profile, f RoadmapACPRetentionFloorV2, key crypto.Signer) (RoadmapAuthorityV3Commission, error) {
	return signAuthorityV3Commission(p, f, key)
}
func SignRoadmapAuthorityV3FirstGrant(dir string, p RoadmapAuthorityV3Profile, prior [32]byte, r RoadmapAuthorityV3Row, priorFloor, f RoadmapACPRetentionFloorV2, issuedAt, credentialUntil int64, key crypto.Signer) (RoadmapAuthorityV3FirstGrant, error) {
	st, e := (authorityV3Store{Dir: dir}).read(p, prior)
	if e != nil || !authorityV3FloorOK(p, priorFloor) || st.SourceFloor != priorFloor.Generation || st.SourceCheckpoint != priorFloor.Checkpoint {
		return authorityV3FirstGrant{}, errLiveLab
	}
	return signAuthorityV3FirstGrant(p, prior, st, r, f, issuedAt, credentialUntil, key)
}

// SignRoadmapAuthorityV3CommissionedOutcome preserves the frozen outcome
// body and domain, but needs only the protected commissioned source signer.
func SignRoadmapAuthorityV3CommissionedOutcome(dir string, p RoadmapAuthorityV3Profile, pin [32]byte, applied RoadmapAuthorityV3Applied, expected RoadmapAuthorityV3Decision, f RoadmapACPRetentionFloorV2, key crypto.Signer) (RoadmapAuthorityV3Outcome, error) {
	if p.Version != authorityV3CommissionedProfileName || verifyAuthorityV3AppliedCheckpoint(authorityV3Store{Dir: dir}, p, pin, applied, expected) != nil || !authorityV3FloorOK(p, f) || f.Generation <= applied.Body.PriorSourceFloor {
		return RoadmapAuthorityV3Outcome{}, errLiveLab
	}
	b := authorityV3OutcomeBody{Applied: applied, Floor: f}
	sig, e := authorityV3ProtectedSourceSign(authorityV3OutcomeDomain, b, key, p.Source)
	if e != nil {
		return RoadmapAuthorityV3Outcome{}, e
	}
	return RoadmapAuthorityV3Outcome{b, sig}, nil
}
