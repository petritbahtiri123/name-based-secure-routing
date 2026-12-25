//go:build roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"sort"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// The durable roster is administrative intent only. No reusable grant,
// application session, private key, or raw token is restored by this store.
// Existing single-device authority and its older canonical bytes are unchanged.
const desktopMultiPolicyCapacity = 32
const desktopMultiPolicyMaxBytes = 64 << 10
const desktopMultiShortGrantSeconds uint64 = 180

type desktopMultiPolicySnapshot struct {
	Revision     AuthorityGeneration
	Scope        [32]byte
	ObservedAt   uint64
	ClockInvalid bool
	Rows         []desktopMultiPolicyRow
}
type desktopMultiPolicyRow struct {
	desktopPolicySnapshot
	IssuedAt        uint64
	IssuedUntil     uint64
	RevokeIntent    bool
	LeaseGeneration uint64                         `json:",omitempty"`
	PreviousDigest  *[32]byte                      `json:",omitempty"`
	Prepared        *desktopMultiPreparedSuccessor `json:",omitempty"`
}
type desktopMultiPreparedSuccessor struct {
	Digest                          [32]byte
	Generation, IssuedAt, ExpiresAt uint64
}
type desktopMultiPolicyStore struct{ *desktopPolicyStore }

func newDesktopMultiPolicyStore(stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer) (*desktopMultiPolicyStore, error) {
	base, err := newDesktopPolicyStore(stateDir, anchorDir, route, pin, signer)
	if err != nil {
		return nil, err
	}
	// Distinct authenticated scope: an old single-device snapshot cannot be
	// interpreted as a multi-device roster or vice versa.
	base.scope = desktopMultiPolicyScope(base.scope)
	return &desktopMultiPolicyStore{base}, nil
}
func desktopMultiPolicyScope(base [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("NBSR desktop multi policy scope v1\x00"), base[:]...))
}

func (s *desktopMultiPolicyStore) validMulti(snapshot desktopMultiPolicySnapshot) bool {
	if snapshot.Scope != s.scope || snapshot.Revision == 0 || snapshot.ObservedAt == 0 || !validUnixTime(snapshot.ObservedAt) || snapshot.Rows == nil || len(snapshot.Rows) > desktopMultiPolicyCapacity {
		return false
	}
	seenProofs := make(map[[32]byte]bool, len(snapshot.Rows))
	seenKeys := make(map[[32]byte]bool, len(snapshot.Rows))
	seenGrants := make(map[[32]byte]bool, len(snapshot.Rows))
	for i, row := range snapshot.Rows {
		if !s.valid(row.desktopPolicySnapshot) || row.Revision > snapshot.Revision || seenProofs[row.PublicKey] || seenKeys[row.Device.SigningKey.ID] || (i > 0 && bytes.Compare(snapshot.Rows[i-1].Device.ID[:], row.Device.ID[:]) >= 0) {
			return false
		}
		switch row.Phase {
		case desktopPolicyEnrolled:
			if row.GrantDigest != ([32]byte{}) || row.IssuedAt != 0 || row.IssuedUntil != 0 || row.RevokeIntent {
				return false
			}
		case desktopPolicyRevoked:
			if !row.RevokeIntent {
				return false
			}
			if row.GrantDigest == ([32]byte{}) {
				if row.IssuedAt != 0 || row.IssuedUntil != 0 {
					return false
				}
			} else {
				if seenGrants[row.GrantDigest] || row.EntitlementStart == 0 || row.IssuedAt < row.EntitlementStart || row.IssuedAt > snapshot.ObservedAt || row.IssuedUntil <= row.IssuedAt || row.IssuedUntil-row.IssuedAt > desktopMultiShortGrantSeconds || row.IssuedUntil > row.EntitlementUntil || row.IssuedUntil > row.Device.CredentialExpiresAt {
					return false
				}
				seenGrants[row.GrantDigest] = true
			}
		case desktopPolicyAllowed:
			if row.GrantDigest != ([32]byte{}) || row.IssuedAt != 0 || row.IssuedUntil != 0 || row.RevokeIntent || row.EntitlementStart == 0 || row.EntitlementStart > snapshot.ObservedAt || row.EntitlementUntil <= snapshot.ObservedAt {
				return false
			}
		case desktopPolicyIssued, desktopPolicyRevoking:
			if row.GrantDigest == ([32]byte{}) || seenGrants[row.GrantDigest] || row.EntitlementStart == 0 || row.IssuedAt < row.EntitlementStart || row.IssuedAt > snapshot.ObservedAt || row.IssuedUntil <= row.IssuedAt || row.IssuedUntil-row.IssuedAt > desktopMultiShortGrantSeconds || row.IssuedUntil > row.EntitlementUntil || row.IssuedUntil > row.Device.CredentialExpiresAt {
				return false
			}
			if row.Phase == desktopPolicyIssued && (row.RevokeIntent || row.IssuedUntil <= snapshot.ObservedAt) {
				return false
			}
			seenGrants[row.GrantDigest] = true
		default:
			return false
		}
		if row.GrantDigest == ([32]byte{}) {
			if row.LeaseGeneration != 0 || row.Prepared != nil || row.PreviousDigest != nil {
				return false
			}
		} else {
			if row.LeaseGeneration > desktopMultiMaxLeaseGeneration {
				return false
			}
			if row.PreviousDigest != nil {
				if row.LeaseGeneration < 2 || *row.PreviousDigest == ([32]byte{}) || seenGrants[*row.PreviousDigest] {
					return false
				}
				seenGrants[*row.PreviousDigest] = true
			} else if row.LeaseGeneration > 1 {
				return false
			}
			if row.Prepared != nil {
				p := row.Prepared
				if row.Phase != desktopPolicyIssued && row.Phase != desktopPolicyRevoking && row.Phase != desktopPolicyRevoked {
					return false
				}
				if p.Digest == ([32]byte{}) || seenGrants[p.Digest] || p.Generation != row.effectiveLeaseGeneration()+1 ||
					p.Generation > desktopMultiMaxLeaseGeneration || p.IssuedAt < row.IssuedAt || p.IssuedAt >= row.IssuedUntil ||
					p.IssuedAt > snapshot.ObservedAt || p.ExpiresAt <= row.IssuedUntil || p.ExpiresAt <= p.IssuedAt ||
					p.ExpiresAt-p.IssuedAt > desktopMultiShortGrantSeconds || p.ExpiresAt > row.EntitlementUntil || p.ExpiresAt > row.Device.CredentialExpiresAt {
					return false
				}
				seenGrants[p.Digest] = true
			}
		}
		seenProofs[row.PublicKey] = true
		seenKeys[row.Device.SigningKey.ID] = true
	}
	return true
}
func (s *desktopMultiPolicyStore) readMulti(anchor SignedGenerationFloor) (desktopMultiPolicySnapshot, error) {
	var snapshot desktopMultiPolicySnapshot
	raw, err := s.readAnchored(anchor, desktopMultiPolicyMaxBytes)
	if err != nil {
		return snapshot, err
	}
	if json.Unmarshal(raw, &snapshot) != nil {
		return desktopMultiPolicySnapshot{}, ErrFloorInvalid
	}
	canonical, err := json.Marshal(snapshot)
	if err != nil || !bytes.Equal(raw, canonical) || !s.validMulti(snapshot) || snapshot.Revision != anchor.Generation {
		return desktopMultiPolicySnapshot{}, ErrFloorInvalid
	}
	return snapshot, nil
}
func (s *desktopMultiPolicyStore) writeMulti(ctx context.Context, snapshot desktopMultiPolicySnapshot, path string) error {
	if !s.validMulti(snapshot) {
		return ErrInvalidAuthority
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	return s.writeAnchored(ctx, snapshot.Revision, raw, path, desktopMultiPolicyMaxBytes)
}

func provisionDesktopMultiPolicyStore(ctx context.Context, stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer, now uint64) (*desktopMultiPolicyStore, desktopMultiPolicySnapshot, error) {
	s, err := newDesktopMultiPolicyStore(stateDir, anchorDir, route, pin, signer)
	if err != nil || ctx == nil || now == 0 || !validUnixTime(now) {
		return nil, desktopMultiPolicySnapshot{}, ErrInvalidAuthority
	}
	if err = ctx.Err(); err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	if err = CreateLocalOperatorDirectory(stateDir); err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	if err = CreateLocalOperatorDirectory(anchorDir); err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	snapshot := desktopMultiPolicySnapshot{Revision: 1, Scope: s.scope, ObservedAt: now, Rows: make([]desktopMultiPolicyRow, 0)}
	err = s.withStateLock(ctx, func() error {
		for _, path := range []string{s.statePath, s.floor.path} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return ErrFloorInvalid
			}
		}
		return s.writeMulti(ctx, snapshot, s.floor.path)
	})
	if err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	return s, snapshot, nil
}
func openDesktopMultiPolicyStore(ctx context.Context, stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer, now uint64) (*desktopMultiPolicyStore, desktopMultiPolicySnapshot, error) {
	s, err := newDesktopMultiPolicyStore(stateDir, anchorDir, route, pin, signer)
	if err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	current, err := s.observe(ctx, now)
	if err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	// A source restart cannot prove gateway termination. Preserve exact
	// pending digest and entitlement; disable new issue for each old grant.
	current, err = s.update(ctx, current.Revision, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		changed := false
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Phase == desktopPolicyIssued {
				row.Phase = desktopPolicyRevoking
				row.Revision = next.Revision + 1
				changed = true
			}
		}
		return changed, nil
	})
	if err != nil {
		return nil, desktopMultiPolicySnapshot{}, err
	}
	return s, current, nil
}
func (s *desktopMultiPolicyStore) update(ctx context.Context, expected AuthorityGeneration, now uint64, act func(*desktopMultiPolicySnapshot) (bool, error)) (desktopMultiPolicySnapshot, error) {
	if s == nil || ctx == nil || now == 0 || !validUnixTime(now) {
		return desktopMultiPolicySnapshot{}, ErrInvalidAuthority
	}
	var result desktopMultiPolicySnapshot
	var decision error
	err := s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(path string, anchor SignedGenerationFloor) error {
			current, err := s.readMulti(anchor)
			if err != nil {
				return err
			}
			if current.ClockInvalid || current.Revision >= ^AuthorityGeneration(0)-1 {
				return ErrPolicyDenied
			}
			next := current
			next.Rows = append(make([]desktopMultiPolicyRow, 0, len(current.Rows)), current.Rows...)
			changed := false
			if now < current.ObservedAt {
				next.ClockInvalid = true
				changed = true
				decision = ErrPolicyDenied
			} else {
				if now > current.ObservedAt {
					next.ObservedAt = now
					changed = true
				}
				// Expiry is an irreversible transition for this entitlement.
				// A new explicit admin grant is needed even if time moves back.
				for i := range next.Rows {
					row := &next.Rows[i]
					if row.Phase == desktopPolicyAllowed && now >= row.EntitlementUntil {
						row.Phase = desktopPolicyEnrolled
						row.EntitlementStart, row.EntitlementUntil = 0, 0
						row.Revision = current.Revision + 1
						changed = true
					} else if row.Phase == desktopPolicyIssued && now >= row.IssuedUntil {
						row.Phase = desktopPolicyRevoking
						row.Revision = current.Revision + 1
						changed = true
					}
				}
				if act != nil {
					if expected == 0 || expected != current.Revision {
						decision = ErrPolicyDenied
					} else {
						modified, e := act(&next)
						if e != nil {
							decision = e
						} else {
							changed = changed || modified
						}
					}
				}
			}
			if changed {
				next.Revision = current.Revision + 1
				if err = s.writeMulti(ctx, next, path); err != nil {
					return err
				}
			}
			result = next
			return nil
		})
	})
	if err != nil {
		return desktopMultiPolicySnapshot{}, err
	}
	if decision != nil {
		return desktopMultiPolicySnapshot{}, decision
	}
	return result, nil
}
func (s *desktopMultiPolicyStore) observe(ctx context.Context, now uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, 0, now, nil)
}

func (s *desktopMultiPolicyStore) enroll(ctx context.Context, expected AuthorityGeneration, now uint64, device identity.DeviceIdentity, public [32]byte) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		row := desktopMultiPolicyRow{desktopPolicySnapshot: desktopPolicySnapshot{Revision: next.Revision + 1, Scope: s.scope, Phase: desktopPolicyEnrolled, Device: device, PublicKey: public}}
		if !s.valid(row.desktopPolicySnapshot) || now < device.CredentialNotBefore || now >= device.CredentialExpiresAt || len(next.Rows) >= desktopMultiPolicyCapacity {
			return false, ErrPolicyDenied
		}
		for _, old := range next.Rows {
			if old.Device.ID == device.ID || old.PublicKey == public || old.Device.SigningKey.ID == device.SigningKey.ID {
				return false, ErrPolicyDenied
			}
		}
		next.Rows = append(next.Rows, row)
		sort.Slice(next.Rows, func(i, j int) bool { return bytes.Compare(next.Rows[i].Device.ID[:], next.Rows[j].Device.ID[:]) < 0 })
		return true, nil
	})
}
func (s *desktopMultiPolicyStore) grant(ctx context.Context, expected AuthorityGeneration, now uint64, id [32]byte, seconds uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		if seconds == 0 || !validDesktopEntitlement(now, now+seconds) {
			return false, ErrPolicyDenied
		}
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			if (row.Phase != desktopPolicyEnrolled && row.Phase != desktopPolicyAllowed) || now < row.Device.CredentialNotBefore || now >= row.Device.CredentialExpiresAt {
				return false, ErrPolicyDenied
			}
			row.Phase = desktopPolicyAllowed
			row.EntitlementStart, row.EntitlementUntil = now, now+seconds
			row.Revision = next.Revision + 1
			return true, nil
		}
		return false, ErrPolicyDenied
	})
}
func (s *desktopMultiPolicyStore) revoke(ctx context.Context, expected AuthorityGeneration, now uint64, id [32]byte) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			if row.Phase == desktopPolicyRevoked {
				return false, nil
			}
			if row.Phase == desktopPolicyIssued || row.Phase == desktopPolicyRevoking {
				row.Phase = desktopPolicyRevoking
			} else {
				row.Phase = desktopPolicyRevoked
			}
			row.RevokeIntent = true
			row.Revision = next.Revision + 1
			return true, nil
		}
		return false, ErrPolicyDenied
	})
}

// Called only after the trusted issuer/verifier has established the exact
// artifact and its route/workload bounds. The ledger does not store raw
// grants or restore one as authorization. Pending withdrawal blocks fresh
// issuance until a future verified gateway acknowledgement path resolves it.
func (s *desktopMultiPolicyStore) recordIssued(ctx context.Context, expected AuthorityGeneration, now uint64, id, digest [32]byte, expires uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		if digest == ([32]byte{}) || expires <= now || expires-now > desktopMultiShortGrantSeconds || !validUnixTime(expires) {
			return false, ErrPolicyDenied
		}
		for _, row := range next.Rows {
			if row.hasGrantDigest(digest) {
				return false, ErrPolicyDenied
			}
		}
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			if row.Phase != desktopPolicyAllowed || expires > row.EntitlementUntil || expires > row.Device.CredentialExpiresAt || now < row.Device.CredentialNotBefore {
				return false, ErrPolicyDenied
			}
			row.Phase = desktopPolicyIssued
			row.GrantDigest = digest
			row.IssuedAt, row.IssuedUntil = now, expires
			row.LeaseGeneration = 1
			row.Revision = next.Revision + 1
			return true, nil
		}
		return false, ErrPolicyDenied
	})
}

// The caller is the owned gateway control path, only after verification
// of its matching selective withdrawal receipt (not an operator command).
// For restart-only withdrawal, retain the administrative intent but wait
// until the previous exact grant expiry; no old unexpired grant is reissued.
// The actual verified gateway callback is not wired into this lab store yet.
func (s *desktopMultiPolicyStore) confirmWithdrawal(ctx context.Context, expected AuthorityGeneration, now uint64, id, digest [32]byte) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		if digest == ([32]byte{}) {
			return false, ErrBindingMismatch
		}
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			if row.Phase != desktopPolicyRevoking || row.GrantDigest != digest || row.Prepared != nil {
				return false, ErrBindingMismatch
			}
			if row.RevokeIntent {
				row.Phase = desktopPolicyRevoked // retain exact terminal digest
			} else {
				if now < row.IssuedUntil {
					return false, ErrPolicyDenied
				}
				row.GrantDigest = [32]byte{}
				row.IssuedAt, row.IssuedUntil = 0, 0
				row.LeaseGeneration, row.PreviousDigest = 0, nil
				if now < row.EntitlementUntil {
					row.Phase = desktopPolicyAllowed
				} else {
					row.Phase = desktopPolicyEnrolled
					row.EntitlementStart, row.EntitlementUntil = 0, 0
				}
			}
			row.Revision = next.Revision + 1
			return true, nil
		}
		return false, ErrBindingMismatch
	})
}

// Administrative intent is checked against the exact registered identity
// and current independent clock. This is NOT a grant or network authorization;
// caller must separately verify proof-of-possession, current policy, route and
// session, and issue a fresh short-lived grant.
func (s *desktopMultiPolicyStore) authorizeIntent(ctx context.Context, now uint64, device identity.DeviceIdentity) (bool, error) {
	snapshot, err := s.observe(ctx, now)
	if err != nil {
		return false, err
	}
	for _, row := range snapshot.Rows {
		if row.Device == device && row.Phase == desktopPolicyAllowed && now >= row.Device.CredentialNotBefore && now < row.Device.CredentialExpiresAt && now < row.EntitlementUntil {
			return true, nil
		}
	}
	return false, nil
}

// ResolveDeviceACPRequestKey supplies only the registered public identity to
// the existing ACP signature verifier. Application grant revocation is not a
// credential revocation: known devices can still obtain a signed denial.
// Neither this resolver nor a successful signature grants application access.
func (s *desktopMultiPolicyStore) ResolveDeviceACPRequestKey(ctx context.Context, kid []byte, now uint64) (DeviceACPRequestKey, error) {
	if len(kid) != 32 {
		return DeviceACPRequestKey{}, ErrUnknownIdentity
	}
	snapshot, err := s.observe(ctx, now)
	if err != nil {
		return DeviceACPRequestKey{}, ErrUnknownIdentity
	}
	return resolveDesktopMultiACPRequestKey(snapshot, kid, now)
}

func resolveDesktopMultiACPRequestKey(snapshot desktopMultiPolicySnapshot, kid []byte, now uint64) (DeviceACPRequestKey, error) {
	for _, row := range snapshot.Rows {
		d := row.Device
		if !bytes.Equal(kid, d.SigningKey.ID[:]) || validateEnrollmentDeviceIdentityTemporal(d, now) != nil {
			continue
		}
		key := DeviceACPRequestKey{
			KID: d.SigningKey.ID, PublicKey: row.PublicKey, Purpose: d.SigningKey.Purpose,
			Thumbprint: d.SigningKey.Thumbprint, KeyGeneration: d.SigningKey.Generation,
			DeviceID: d.ID, CredentialGeneration: d.CredentialGeneration,
			CredentialNotBefore: d.CredentialNotBefore, CredentialExpiresAt: d.CredentialExpiresAt,
			SourceOperator: d.SourceOperatorID, NotBefore: d.CredentialNotBefore, ExpiresAt: d.CredentialExpiresAt,
		}
		if validDeviceACPRequestKey(key, kid, now) {
			return key, nil
		}
	}
	return DeviceACPRequestKey{}, ErrUnknownIdentity
}
