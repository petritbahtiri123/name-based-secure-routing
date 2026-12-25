//go:build roadmap_fixture

package authority

import "context"

// A local lab generation bound, independent of the gateway's global maximum
// 256 policy revisions. No new protocol field or extended grant lifetime.
const desktopMultiMaxLeaseGeneration uint64 = 256

func (r desktopMultiPolicyRow) effectiveLeaseGeneration() uint64 {
	// Read legacy signed multi-roster snapshots without changing their bytes.
	if r.LeaseGeneration == 0 && r.GrantDigest != ([32]byte{}) {
		return 1
	}
	return r.LeaseGeneration
}

func (r desktopMultiPolicyRow) hasGrantDigest(digest [32]byte) bool {
	return r.GrantDigest == digest ||
		(r.PreviousDigest != nil && *r.PreviousDigest == digest) ||
		(r.Prepared != nil && r.Prepared.Digest == digest)
}

// prepareSuccessor records a verified candidate, not authority to use it.
// The trusted source issuer/verifier must first bind the actual signed Renew
// request and exact artifact to this owner, prior digest and route/PoP. The
// durable record exists before any gateway apply or delivery. One possible
// successor per owner bounds crash ambiguity; no raw grants are stored.
func (s *desktopMultiPolicyStore) prepareSuccessor(ctx context.Context, expected AuthorityGeneration, now uint64, id, prior, successor [32]byte, generation, expires uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		if prior == ([32]byte{}) || successor == ([32]byte{}) || prior == successor ||
			generation == 0 || generation >= desktopMultiMaxLeaseGeneration || expires <= now ||
			expires-now > desktopMultiShortGrantSeconds || !validUnixTime(expires) {
			return false, ErrPolicyDenied
		}
		for _, row := range next.Rows {
			if row.hasGrantDigest(successor) {
				return false, ErrPolicyDenied
			}
		}
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			if row.Phase != desktopPolicyIssued || row.RevokeIntent || row.Prepared != nil ||
				row.GrantDigest != prior || row.effectiveLeaseGeneration() != generation ||
				now < row.Device.CredentialNotBefore || now < row.IssuedAt || now >= row.IssuedUntil ||
				expires <= row.IssuedUntil || expires > row.EntitlementUntil || expires > row.Device.CredentialExpiresAt {
				return false, ErrPolicyDenied
			}
			row.Prepared = &desktopMultiPreparedSuccessor{Digest: successor, Generation: generation + 1, IssuedAt: now, ExpiresAt: expires}
			row.Revision = next.Revision + 1
			return true, nil
		}
		return false, ErrPolicyDenied
	})
}

// Only a trusted verified gateway-applied receipt for the exact prepared
// successor may call this transition. It does not implement the gateway
// receipt verifier or assert that an actual gateway applied the candidate.
func (s *desktopMultiPolicyStore) confirmSuccessor(ctx context.Context, expected AuthorityGeneration, now uint64, id, prior, successor [32]byte, generation uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			p := row.Prepared
			if row.Phase != desktopPolicyIssued || row.RevokeIntent || p == nil ||
				row.GrantDigest != prior || row.effectiveLeaseGeneration() != generation ||
				p.Digest != successor || p.Generation != generation+1 ||
				now >= row.IssuedUntil || now >= p.ExpiresAt || now < p.IssuedAt {
				return false, ErrBindingMismatch
			}
			old := row.GrantDigest
			row.PreviousDigest = &old
			row.GrantDigest, row.LeaseGeneration = p.Digest, p.Generation
			row.IssuedAt, row.IssuedUntil = p.IssuedAt, p.ExpiresAt
			row.Prepared = nil
			row.Revision = next.Revision + 1
			return true, nil
		}
		return false, ErrBindingMismatch
	})
}

// A crash or concurrent explicit revoke can leave the predecessor and
// prepared successor as two possible live grants. An ordinary single-digest
// receipt cannot resolve this ambiguity. The trusted caller must verify a
// gateway withdrawal receipt covering BOTH possible digests and the same
// owner's complete active lineage, not simply two unrelated retired markers.
// This transition remains a unit-tested contract until such a receipt exists.
func (s *desktopMultiPolicyStore) confirmRenewalWithdrawal(ctx context.Context, expected AuthorityGeneration, now uint64, id, prior, successor [32]byte, generation uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			p := row.Prepared
			if row.Phase != desktopPolicyRevoking || p == nil || row.GrantDigest != prior ||
				row.effectiveLeaseGeneration() != generation || p.Digest != successor || p.Generation != generation+1 {
				return false, ErrBindingMismatch
			}
			if row.RevokeIntent {
				// Keep the bounded pair as terminal evidence; no new issuance.
				row.Phase = desktopPolicyRevoked
			} else {
				// A clock change cannot synthesize an acknowledgement or allow
				// the old unexpired successor to be replayed.
				if now < p.ExpiresAt {
					return false, ErrPolicyDenied
				}
				row.GrantDigest = [32]byte{}
				row.IssuedAt, row.IssuedUntil, row.LeaseGeneration = 0, 0, 0
				row.Prepared, row.PreviousDigest = nil, nil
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

// The source CAS already committed, but the gateway did not deliver a usable
// successor (for example its independently signed ACK storage failed). The
// trusted caller must verify the gateway's complete-lineage withdrawal for
// this exact current+previous pair, not reinterpret it as Prepared. Because
// prepare/confirm required the successor expiry strictly after its prior
// expiry, waiting until the exact committed deadline covers both artifacts.
func (s *desktopMultiPolicyStore) confirmCommittedRenewalWithdrawal(ctx context.Context, expected AuthorityGeneration, now uint64, id, prior, successor [32]byte, generation, issuedAt, expiresAt uint64) (desktopMultiPolicySnapshot, error) {
	return s.update(ctx, expected, now, func(next *desktopMultiPolicySnapshot) (bool, error) {
		if generation == 0 || generation >= desktopMultiMaxLeaseGeneration || prior == ([32]byte{}) || successor == ([32]byte{}) || prior == successor {
			return false, ErrBindingMismatch
		}
		for i := range next.Rows {
			row := &next.Rows[i]
			if row.Device.ID != id {
				continue
			}
			if row.Phase != desktopPolicyRevoking || row.Prepared != nil || row.PreviousDigest == nil || *row.PreviousDigest != prior || row.GrantDigest != successor || row.effectiveLeaseGeneration() != generation+1 || row.IssuedAt != issuedAt || row.IssuedUntil != expiresAt {
				return false, ErrBindingMismatch
			}
			if row.RevokeIntent {
				row.Phase = desktopPolicyRevoked
			} else {
				if now < row.IssuedUntil {
					return false, ErrPolicyDenied
				}
				row.GrantDigest = [32]byte{}
				row.IssuedAt, row.IssuedUntil, row.LeaseGeneration = 0, 0, 0
				row.PreviousDigest = nil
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
