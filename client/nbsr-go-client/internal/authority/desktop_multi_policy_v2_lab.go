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

const sourceV2ExpectationMaxBytes = 8192

type sourceV2ExpectationConfig struct {
	Scope, SourcePin, GatewayPin, Issuer, Policy [32]byte
	Operator, Profile, Service                   string
}
type sourceV2ExpectationBody struct {
	Config      sourceV2ExpectationConfig
	Applied     wirepeer.RoadmapACPCommitProof
	SourceFloor SignedGenerationFloor
	RowRevision AuthorityGeneration
	Lineage     string
}
type sourceV2ExpectationRecord struct {
	Body      sourceV2ExpectationBody
	Signature [64]byte
}

func sourceV2ExpectationBytes(b sourceV2ExpectationBody) []byte {
	raw, _ := json.Marshal(b)
	return append([]byte("NBSR local source terminal expectation v2\x00"), raw...)
}
func validSourceV2Config(c sourceV2ExpectationConfig) bool {
	z := [32]byte{}
	return c.Scope != z && c.SourcePin != z && c.GatewayPin != z && c.Issuer != z && c.Policy != z &&
		c.SourcePin != c.GatewayPin && c.SourcePin != c.Issuer && c.GatewayPin != c.Issuer &&
		validTextID(c.Operator) && validTextID(c.Profile) && validTextID(c.Service)
}
func validSourceV2Record(r sourceV2ExpectationRecord, c sourceV2ExpectationConfig, owner [32]byte) bool {
	b := r.Body
	f := b.SourceFloor
	a := b.Applied.Body
	return validSourceV2Config(c) && b.Config == c && owner != ([32]byte{}) && a.ACP != nil && a.ACP.Owner == owner && a.Request.Service == c.Service &&
		(b.Lineage == "committed" || b.Lineage == "prepared") && b.RowRevision > 0 && b.RowRevision <= f.Generation &&
		retentionSourceVerified(retentionAnchorConfig{Scope: c.Scope, SourceOperator: c.Operator, Profile: c.Profile, SourcePin: c.SourcePin}, f) &&
		wirepeer.VerifyRoadmapACPWithdrawalV2Applied(b.Applied, c.GatewayPin) == nil &&
		ed25519.Verify(c.SourcePin[:], sourceV2ExpectationBytes(b), r.Signature[:])
}
func sourceV2ExpectationPath(dir string, owner [32]byte) string {
	return filepath.Join(dir, fmt.Sprintf("%x.v2", owner))
}
func readSourceV2Expectation(dir string, c sourceV2ExpectationConfig, owner, pin [32]byte) (sourceV2ExpectationRecord, error) {
	var zero sourceV2ExpectationRecord
	if pin == ([32]byte{}) || owner == ([32]byte{}) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || validateLocalOperatorDirectory(dir) != nil {
		return zero, ErrStoragePathRejected
	}
	raw, found, e := readEnrollmentStateBlob(sourceV2ExpectationPath(dir, owner))
	if e != nil || !found || len(raw) > sourceV2ExpectationMaxBytes || sha256.Sum256(raw) != pin {
		return zero, ErrFloorInvalid
	}
	var r sourceV2ExpectationRecord
	if json.Unmarshal(raw, &r) != nil || !validSourceV2Record(r, c, owner) {
		return zero, ErrBindingMismatch
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canon) {
		return zero, ErrFloorInvalid
	}
	return r, nil
}
func (s *desktopMultiPolicyStore) sourceV2ConfigOK(dir string, c sourceV2ExpectationConfig) bool {
	return s != nil && validSourceV2Config(c) && c.Scope == s.scope && c.SourcePin == s.pin && c.Operator == s.floor.sourceOperator && c.Profile == s.floor.profile && filepath.IsAbs(dir) && filepath.Clean(dir) == dir && desktopPolicyRootSeparated(dir, filepath.Dir(s.statePath)) && desktopPolicyRootSeparated(dir, filepath.Dir(s.floor.path)) && validateLocalOperatorDirectory(dir) == nil
}
func v2CommittedRowMatches(row desktopMultiPolicyRow, proof wirepeer.RoadmapACPCommitProof) bool {
	b := proof.Body
	return b.ACP != nil && b.Deadline > 0 && row.Device.ID == b.ACP.Owner && row.Prepared == nil && row.PreviousDigest != nil &&
		*row.PreviousDigest == b.Request.Previous && row.GrantDigest == b.Successor && row.effectiveLeaseGeneration() == b.Generation &&
		row.IssuedAt == b.ACP.IssuedAt && row.IssuedUntil == uint64(b.Deadline)
}

func v2PreparedRowMatches(row desktopMultiPolicyRow, proof wirepeer.RoadmapACPCommitProof) bool {
	b := proof.Body
	p := row.Prepared
	return b.ACP != nil && b.Deadline > 0 && row.Device.ID == b.ACP.Owner && p != nil && row.GrantDigest == b.Request.Previous &&
		row.effectiveLeaseGeneration() == b.Request.Generation && p.Generation == b.Generation && p.Digest == b.Successor &&
		p.IssuedAt == b.ACP.IssuedAt && p.ExpiresAt == uint64(b.Deadline) && row.IssuedUntil < p.ExpiresAt
}

// Source expectation is create-only, at most one per owner in this bounded
// local profile. It is signed while the exact source committed row and
// signed source checkpoint are verified under the existing store locks.
// No private key or raw grant is stored here.
func (s *desktopMultiPolicyStore) persistSourceV2Expectation(ctx context.Context, dir string, c sourceV2ExpectationConfig, applied wirepeer.RoadmapACPCommitProof, revision AuthorityGeneration) (pin [32]byte, result error) {
	if ctx == nil || ctx.Err() != nil || !s.sourceV2ConfigOK(dir, c) || applied.Body.ACP == nil || wirepeer.VerifyRoadmapACPWithdrawalV2Applied(applied, c.GatewayPin) != nil {
		return pin, ErrInvalidAuthority
	}
	owner := applied.Body.ACP.Owner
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
			var rowRevision AuthorityGeneration
			for _, row := range state.Rows {
				if row.Phase != desktopPolicyIssued || row.RevokeIntent || row.Revision > revision {
					continue
				}
				if v2CommittedRowMatches(row, applied) {
					lineage = "committed"
					rowRevision = row.Revision
					break
				}
				if v2PreparedRowMatches(row, applied) {
					lineage = "prepared"
					rowRevision = row.Revision
					break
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
			closeErr := handle.Close()
			if (e != nil && e != io.EOF) || closeErr != nil || len(entries) >= desktopMultiPolicyCapacity {
				return ErrStoragePathRejected
			}
			b := sourceV2ExpectationBody{Config: c, Applied: applied, SourceFloor: f, RowRevision: rowRevision, Lineage: lineage}
			sig, e := s.signer.Sign(rand.Reader, sourceV2ExpectationBytes(b), crypto.Hash(0))
			if e != nil || len(sig) != 64 {
				return ErrInvalidAuthority
			}
			rec := sourceV2ExpectationRecord{Body: b, Signature: [64]byte(sig)}
			if !validSourceV2Record(rec, c, owner) {
				return ErrBindingMismatch
			}
			raw, e := json.Marshal(rec)
			if e != nil || len(raw) > sourceV2ExpectationMaxBytes {
				return ErrInvalidAuthority
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if e = writeEnrollmentStateIntegrityBlobAtomically(sourceV2ExpectationPath(dir, owner), raw); e != nil {
				return e
			}
			candidate := sha256.Sum256(raw)
			if _, e = readSourceV2Expectation(dir, c, owner, candidate); e != nil {
				return e
			}
			pin = candidate
			return nil
		})
	})
	if result != nil {
		return [32]byte{}, result
	}
	return pin, nil
}
func sourceV2RecoveryMatches(r wirepeer.RoadmapACPWithdrawalV2RecoveryContext, c sourceV2ExpectationConfig) bool {
	return r.Anchor.ReceiptPin == c.GatewayPin && r.Anchor.Issuer == c.Issuer && r.Anchor.Policy == c.Policy && r.Service == c.Service
}

// Explicit local v2 disposition: read the independently retained record from
// disk under pinned source/gateway keys, verify terminal evidence, then read
// the current signed source state under its existing locks. The final CAS
// retains the exact monotonic revision and never restores either artifact.
func (s *desktopMultiPolicyStore) confirmWithdrawalV2(ctx context.Context, expected AuthorityGeneration, now uint64, recovery wirepeer.RoadmapACPWithdrawalV2RecoveryContext, dir string, c sourceV2ExpectationConfig, owner, pin [32]byte) (desktopMultiPolicySnapshot, error) {
	if ctx == nil || ctx.Err() != nil || !s.sourceV2ConfigOK(dir, c) || !sourceV2RecoveryMatches(recovery, c) {
		return desktopMultiPolicySnapshot{}, ErrInvalidAuthority
	}
	record, e := readSourceV2Expectation(dir, c, owner, pin)
	if e != nil {
		return desktopMultiPolicySnapshot{}, e
	}
	applied := record.Body.Applied
	if _, e = wirepeer.ReadRoadmapACPWithdrawalV2(recovery, applied, c.GatewayPin); e != nil {
		return desktopMultiPolicySnapshot{}, ErrBindingMismatch
	}
	b := applied.Body
	e = s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(_ string, f SignedGenerationFloor) error {
			current, e := s.readMulti(f)
			if e != nil {
				return e
			}
			historical := record.Body.SourceFloor
			if current.ClockInvalid || current.Revision != expected || f.Generation < historical.Generation ||
				(f.Generation == historical.Generation && !sameSignedGenerationFloor(f, historical)) {
				return ErrBindingMismatch
			}
			for _, row := range current.Rows {
				if row.Device.ID != owner {
					continue
				}
				if row.Phase == desktopPolicyRevoking && row.Revision >= record.Body.RowRevision &&
					((record.Body.Lineage == "committed" && v2CommittedRowMatches(row, applied)) || (record.Body.Lineage == "prepared" && v2PreparedRowMatches(row, applied))) {
					if !row.RevokeIntent && now < uint64(b.Deadline) {
						return ErrPolicyDenied
					}
					return nil
				}
				return ErrBindingMismatch
			}
			return ErrBindingMismatch
		})
	})
	if e != nil {
		return desktopMultiPolicySnapshot{}, e
	}
	if record.Body.Lineage == "prepared" {
		return s.confirmRenewalWithdrawal(ctx, expected, now, owner, b.Request.Previous, b.Successor, b.Request.Generation)
	}
	return s.confirmCommittedRenewalWithdrawal(ctx, expected, now, owner, b.Request.Previous, b.Successor, b.Request.Generation, b.ACP.IssuedAt, uint64(b.Deadline))
}
