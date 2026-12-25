//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

const commissionedAdminMaxCommands = 256
const commissionedAdminMaxLine = 4096

type commissionedAdminCommand struct {
	Profile, Op      string
	Seq              uint64
	Owner            [32]byte
	Service          string
	TTLSeconds       uint64
	ExpectedRevision AuthorityGeneration
}
type commissionedAdminRow struct {
	Owner            [32]byte
	Phase            desktopPolicyPhase
	EntitlementUntil uint64
}
type commissionedAdminReply struct {
	Profile, Op string
	Seq         uint64
	Revision    AuthorityGeneration
	Rows        []commissionedAdminRow
}

func (o *commissionedSourceAuthority) adminSnapshotLocked(ctx context.Context) (desktopMultiPolicySnapshot, error) {
	var zero desktopMultiPolicySnapshot
	if o.bindings == nil || o.profile.Version != wirepeer.RoadmapAuthorityV3CommissionedProfileName {
		return zero, ErrNotReady
	}
	if e := o.currentHeadLocked(ctx); e != nil {
		return zero, e
	}
	st, e := o.store.observe(ctx, o.now())
	if e != nil {
		return zero, o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, st.Revision); e != nil {
		return zero, e
	}
	return st, nil
}

func (o *commissionedSourceAuthority) adminSnapshot(ctx context.Context) (desktopMultiPolicySnapshot, error) {
	if o == nil || ctx == nil || ctx.Err() != nil {
		return desktopMultiPolicySnapshot{}, ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	return o.adminSnapshotLocked(ctx)
}

// The sole commissioned admin mutation boundary. The caller has already
// authenticated its local operator role; no HTTP or client request dispatches
// here. Check the expected source head before observing time, then CAS the
// exact observed state, under the same mutex as ACP requests and proof signing.
func (o *commissionedSourceAuthority) adminMutate(ctx context.Context, op string, expected AuthorityGeneration, owner [32]byte, service string, ttl uint64) (desktopMultiPolicySnapshot, error) {
	var zero desktopMultiPolicySnapshot
	if o == nil || ctx == nil || ctx.Err() != nil {
		return zero, ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	if o.bindings == nil || o.profile.Version != wirepeer.RoadmapAuthorityV3CommissionedProfileName || service != o.route.Intent.ServiceIdentity || owner == ([32]byte{}) || expected == 0 || expected != o.head.Body.SourceRevision || (op != "grant" && op != "revoke") || (op == "grant" && (ttl == 0 || ttl > desktopMaxEntitlementSeconds)) || (op == "revoke" && ttl != 0) {
		return zero, ErrPolicyDenied
	}
	st, e := o.adminSnapshotLocked(ctx)
	if e != nil {
		return zero, e
	}
	at := st.ObservedAt
	found := false
	for _, r := range st.Rows {
		if r.Device.ID != owner {
			continue
		}
		if op == "grant" {
			found = !r.RevokeIntent && (r.Phase == desktopPolicyEnrolled || r.Phase == desktopPolicyAllowed) && at >= r.Device.CredentialNotBefore && at < r.Device.CredentialExpiresAt && validDesktopEntitlement(at, at+ttl) && at+ttl <= r.Device.CredentialExpiresAt
		} else {
			found = !r.RevokeIntent && (r.Phase == desktopPolicyEnrolled || r.Phase == desktopPolicyAllowed || r.Phase == desktopPolicyIssued || r.Phase == desktopPolicyRevoking)
		}
		break
	}
	if !found {
		return zero, ErrPolicyDenied
	}
	if op == "grant" {
		st, e = o.store.grant(ctx, st.Revision, at, owner, ttl)
	} else {
		st, e = o.store.revoke(ctx, st.Revision, at, owner)
	}
	if e != nil {
		return zero, o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, st.Revision); e != nil {
		return zero, e
	}
	return st, nil
}

// Read one canonical line from an inherited private pipe (not network
// ingress). Round-trip equality rejects duplicate/unknown keys and ambiguous
// representations. A malformed frame closes this worker; there is no fallback.
func (o *commissionedSourceAuthority) serveCommissionedAdminPipe(ctx context.Context, in io.Reader, out io.Writer, role string) error {
	if o == nil || ctx == nil || in == nil || out == nil || (role != "admin" && role != "auditor") {
		return ErrInvalidAuthority
	}
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 512), commissionedAdminMaxLine)
	enc := json.NewEncoder(out)
	for i := uint64(1); i <= commissionedAdminMaxCommands; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !scan.Scan() {
			if e := scan.Err(); e != nil {
				return e
			}
			return io.EOF
		}
		raw := scan.Bytes()
		var c commissionedAdminCommand
		if e := json.Unmarshal(raw, &c); e != nil {
			return ErrInvalidAuthority
		}
		canonical, e := json.Marshal(c)
		if e != nil || !bytes.Equal(raw, canonical) || c.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || c.Seq != i {
			return ErrBindingMismatch
		}
		r, exit, e := o.dispatchCommissionedAdmin(ctx, c, role, true)
		if e != nil {
			return e
		}
		if exit {
			return enc.Encode(r)
		}
		if e = enc.Encode(r); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}

// Shared dispatch; the explicit legacy static path retains its original exit behavior.
func (o *commissionedSourceAuthority) dispatchCommissionedAdmin(ctx context.Context, c commissionedAdminCommand, role string, allowExit bool) (commissionedAdminReply, bool, error) {
	r := commissionedAdminReply{Profile: c.Profile, Seq: c.Seq, Op: "rejected"}
	noFields := c.Owner == ([32]byte{}) && c.Service == "" && c.TTLSeconds == 0 && c.ExpectedRevision == 0
	switch c.Op {
	case "status":
		if noFields {
			state, e := o.adminSnapshot(ctx)
			if e != nil {
				return r, false, e
			}
			r.Op = "status"
			r.Revision = state.Revision
			r.Rows = make([]commissionedAdminRow, 0, len(state.Rows))
			for _, row := range state.Rows {
				r.Rows = append(r.Rows, commissionedAdminRow{Owner: row.Device.ID, Phase: row.Phase, EntitlementUntil: row.EntitlementUntil})
			}
		}
	case "grant", "revoke":
		if role == "admin" {
			state, e := o.adminMutate(ctx, c.Op, c.ExpectedRevision, c.Owner, c.Service, c.TTLSeconds)
			if e != nil && !errors.Is(e, ErrPolicyDenied) {
				return r, false, e
			}
			if e == nil {
				r.Revision = state.Revision
				if c.Op == "grant" {
					r.Op = "grant_applied"
				} else {
					for _, row := range state.Rows {
						if row.Device.ID == c.Owner {
							if row.Phase == desktopPolicyRevoking {
								r.Op = "revocation_pending"
							} else if row.Phase == desktopPolicyRevoked {
								r.Op = "revoked"
							}
						}
					}
				}
			}
		}
	case "exit":
		if noFields && allowExit {
			r.Op = "bye"
			return r, true, nil
		}
	}
	return r, false, nil
}
