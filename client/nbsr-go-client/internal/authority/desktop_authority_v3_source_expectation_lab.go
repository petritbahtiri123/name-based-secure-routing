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

const sourceAuthorityV3ExpectationMaxBytes = 8192

type sourceAuthorityV3ExpectationBody struct {
	Profile     wirepeer.RoadmapAuthorityV3Profile
	Applied     wirepeer.RoadmapAuthorityV3Applied
	SourceFloor SignedGenerationFloor
	RowRevision AuthorityGeneration
	Lineage     string
}
type sourceAuthorityV3ExpectationRecord struct {
	Body      sourceAuthorityV3ExpectationBody
	Signature [64]byte
}

func sourceAuthorityV3ExpectationBytes(b sourceAuthorityV3ExpectationBody) []byte {
	raw, _ := json.Marshal(b)
	return append([]byte("NBSR isolated authority source terminal expectation v3\x00"), raw...)
}
func sourceAuthorityV3Config(p wirepeer.RoadmapAuthorityV3Profile) sourceV2ExpectationConfig {
	return sourceV2ExpectationConfig{Scope: p.Scope, SourcePin: p.Source, GatewayPin: p.Gateway, Issuer: p.Issuer, Policy: p.Policy, Operator: p.SourceOperator, Profile: p.SourceProfile, Service: p.Service}
}
func validSourceAuthorityV3Record(r sourceAuthorityV3ExpectationRecord, p wirepeer.RoadmapAuthorityV3Profile, owner [32]byte) bool {
	b := r.Body
	f := b.SourceFloor
	d := b.Applied.Body.Decision
	c := sourceAuthorityV3Config(p)
	return b.Profile == p && validSourceV2Config(c) && owner != ([32]byte{}) && d.Owner == owner && d.Request.Service == p.Service && (b.Lineage == "prepared" || b.Lineage == "committed") && b.RowRevision > 0 && b.RowRevision <= f.Generation &&
		retentionSourceVerified(retentionAnchorConfig{Scope: p.Scope, SourceOperator: p.SourceOperator, Profile: p.SourceProfile, SourcePin: p.Source}, f) && wirepeer.VerifyRoadmapAuthorityV3AppliedSignature(p, b.Applied) == nil && ed25519.Verify(p.Source[:], sourceAuthorityV3ExpectationBytes(b), r.Signature[:])
}
func sourceAuthorityV3ExpectationPath(dir string, owner [32]byte) string {
	return filepath.Join(dir, fmt.Sprintf("%x.v3", owner))
}
func readSourceAuthorityV3Expectation(dir string, p wirepeer.RoadmapAuthorityV3Profile, owner, pin [32]byte) (sourceAuthorityV3ExpectationRecord, error) {
	var zero sourceAuthorityV3ExpectationRecord
	if pin == ([32]byte{}) || owner == ([32]byte{}) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || validateLocalOperatorDirectory(dir) != nil {
		return zero, ErrStoragePathRejected
	}
	raw, found, e := readEnrollmentStateBlob(sourceAuthorityV3ExpectationPath(dir, owner))
	if e != nil || !found || len(raw) > sourceAuthorityV3ExpectationMaxBytes || sha256.Sum256(raw) != pin {
		return zero, ErrFloorInvalid
	}
	var r sourceAuthorityV3ExpectationRecord
	if json.Unmarshal(raw, &r) != nil || !validSourceAuthorityV3Record(r, p, owner) {
		return zero, ErrBindingMismatch
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canon) {
		return zero, ErrFloorInvalid
	}
	return r, nil
}
func authorityV3SourceRowLineage(row desktopMultiPolicyRow, a wirepeer.RoadmapAuthorityV3Applied) string {
	d := a.Body.Decision
	if row.Device.ID != d.Owner || d.Deadline <= 0 {
		return ""
	}
	if row.Prepared != nil && row.GrantDigest == d.Request.Previous && row.effectiveLeaseGeneration() == d.Request.Generation && row.Prepared.Digest == d.Successor && row.Prepared.Generation == d.Generation && row.Prepared.IssuedAt == d.IssuedAt && row.Prepared.ExpiresAt == uint64(d.Deadline) && row.IssuedUntil == uint64(a.Body.PriorDeadline) {
		return "prepared"
	}
	if row.Prepared == nil && row.PreviousDigest != nil && *row.PreviousDigest == d.Request.Previous && row.GrantDigest == d.Successor && row.effectiveLeaseGeneration() == d.Generation && row.IssuedAt == d.IssuedAt && row.IssuedUntil == uint64(d.Deadline) {
		return "committed"
	}
	return ""
}

// Create-only, separately pinned signed source expectation. Validate the
// exact gateway checkpoint before persisting the independently read source row.
func (s *desktopMultiPolicyStore) persistSourceAuthorityV3Expectation(ctx context.Context, dir, gatewayDir string, p wirepeer.RoadmapAuthorityV3Profile, gatewayPin [32]byte, a wirepeer.RoadmapAuthorityV3Applied, d wirepeer.RoadmapAuthorityV3Decision, revision AuthorityGeneration) (pin [32]byte, result error) {
	if ctx == nil || ctx.Err() != nil || !s.sourceV2ConfigOK(dir, sourceAuthorityV3Config(p)) || !desktopPolicyRootSeparated(dir, gatewayDir) || wirepeer.VerifyRoadmapAuthorityV3Applied(gatewayDir, p, gatewayPin, a, d) != nil {
		return pin, ErrInvalidAuthority
	}
	result = s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(_ string, f SignedGenerationFloor) error {
			state, e := s.readMulti(f)
			if e != nil {
				return e
			}
			if state.Revision != revision || state.ClockInvalid {
				return ErrBindingMismatch
			}
			lineage := ""
			var rr AuthorityGeneration
			for _, row := range state.Rows {
				if row.Phase == desktopPolicyIssued && !row.RevokeIntent && row.Revision <= revision {
					if v := authorityV3SourceRowLineage(row, a); v != "" {
						lineage, rr = v, row.Revision
						break
					}
				}
			}
			if lineage == "" {
				return ErrBindingMismatch
			}
			handle, e := os.Open(dir)
			if e != nil {
				return e
			}
			entries, e := handle.ReadDir(desktopMultiPolicyCapacity + 1)
			ce := handle.Close()
			if (e != nil && e != io.EOF) || ce != nil || len(entries) >= desktopMultiPolicyCapacity {
				return ErrStoragePathRejected
			}
			b := sourceAuthorityV3ExpectationBody{Profile: p, Applied: a, SourceFloor: f, RowRevision: rr, Lineage: lineage}
			sig, e := s.signer.Sign(rand.Reader, sourceAuthorityV3ExpectationBytes(b), crypto.Hash(0))
			if e != nil || len(sig) != 64 {
				return ErrInvalidAuthority
			}
			rec := sourceAuthorityV3ExpectationRecord{Body: b, Signature: [64]byte(sig)}
			if !validSourceAuthorityV3Record(rec, p, d.Owner) {
				return ErrBindingMismatch
			}
			raw, e := json.Marshal(rec)
			if e != nil || len(raw) > sourceAuthorityV3ExpectationMaxBytes {
				return ErrInvalidAuthority
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e = writeEnrollmentStateIntegrityBlobAtomically(sourceAuthorityV3ExpectationPath(dir, d.Owner), raw); e != nil {
				return e
			}
			h := sha256.Sum256(raw)
			if _, e = readSourceAuthorityV3Expectation(dir, p, d.Owner, h); e != nil {
				return e
			}
			pin = h
			return nil
		})
	})
	if result != nil {
		return [32]byte{}, result
	}
	return
}

// Explicit admin revocation only. A recovered source expectation and exact
// signed V3 terminal checkpoint must agree before the monotonic source CAS.
func (s *desktopMultiPolicyStore) confirmAuthorityV3Withdrawal(ctx context.Context, expected AuthorityGeneration, now uint64, gatewayDir string, p wirepeer.RoadmapAuthorityV3Profile, gatewayPin [32]byte, t wirepeer.RoadmapAuthorityV3Terminal, dir string, owner, pin [32]byte) (desktopMultiPolicySnapshot, error) {
	if ctx == nil || ctx.Err() != nil || !s.sourceV2ConfigOK(dir, sourceAuthorityV3Config(p)) || !desktopPolicyRootSeparated(dir, gatewayDir) {
		return desktopMultiPolicySnapshot{}, ErrInvalidAuthority
	}
	rec, e := readSourceAuthorityV3Expectation(dir, p, owner, pin)
	if e != nil {
		return desktopMultiPolicySnapshot{}, e
	}
	a := rec.Body.Applied
	d := a.Body.Decision
	if wirepeer.VerifyRoadmapAuthorityV3PendingTerminal(gatewayDir, p, gatewayPin, t, a) != nil {
		return desktopMultiPolicySnapshot{}, ErrBindingMismatch
	}
	e = s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(_ string, f SignedGenerationFloor) error {
			current, e := s.readMulti(f)
			if e != nil {
				return e
			}
			historical := rec.Body.SourceFloor
			if current.ClockInvalid || current.Revision != expected || f.Generation < historical.Generation || (f.Generation == historical.Generation && !sameSignedGenerationFloor(f, historical)) {
				return ErrBindingMismatch
			}
			for _, row := range current.Rows {
				if row.Device.ID != owner {
					continue
				}
				if row.Phase != desktopPolicyRevoking || !row.RevokeIntent || row.Revision < rec.Body.RowRevision || authorityV3SourceRowLineage(row, a) != rec.Body.Lineage {
					return ErrBindingMismatch
				}
				return nil
			}
			return ErrBindingMismatch
		})
	})
	if e != nil {
		return desktopMultiPolicySnapshot{}, e
	}
	if rec.Body.Lineage == "prepared" {
		return s.confirmRenewalWithdrawal(ctx, expected, now, owner, d.Request.Previous, d.Successor, d.Request.Generation)
	}
	return s.confirmCommittedRenewalWithdrawal(ctx, expected, now, owner, d.Request.Previous, d.Successor, d.Request.Generation, d.IssuedAt, uint64(d.Deadline))
}
