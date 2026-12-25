//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

const commissionedGatewayMaxLine = 32768

type commissionedGatewayCommand struct {
	ProfileName, Op    string
	Seq                uint64
	Profile            *wirepeer.RoadmapAuthorityV3Profile
	Pin, Owner, Digest [32]byte
	Row                *wirepeer.RoadmapAuthorityV3Row
	Applied            *wirepeer.RoadmapAuthorityV3Applied
	Decision           *wirepeer.RoadmapAuthorityV3Decision
	Terminal           *wirepeer.RoadmapAuthorityV3Terminal
	Wire               []byte
}
type commissionedGatewayReply struct {
	ProfileName, Op string
	Seq             uint64
	Floor           *wirepeer.RoadmapACPRetentionFloorV2
	Roster          *wirepeer.RoadmapAuthorityV3Commission
	First           *wirepeer.RoadmapAuthorityV3FirstGrant
	Outcome         *wirepeer.RoadmapAuthorityV3Outcome
	Deadline        uint64
}

func (o *commissionedSourceAuthority) gatewayDeadline(ctx context.Context, owner [32]byte) (uint64, error) {
	st, e := o.adminSnapshot(ctx)
	if e != nil {
		return 0, e
	}
	for _, row := range st.Rows {
		if row.Device.ID == owner && row.Phase == desktopPolicyIssued && !row.RevokeIntent && row.EntitlementUntil > row.IssuedUntil {
			return row.EntitlementUntil, nil
		}
	}
	return 0, ErrBindingMismatch
}

// The gateway has its own inherited pipe, cannot execute the admin dispatcher,
// and cannot choose which gateway directory the source reads. Only the
// launcher's pinned gateway signing identity and owned checkpoint root apply.
// Profile MarshalJSON already preserves canonical WideOwners.
func (o *commissionedSourceAuthority) serveCommissionedGatewayPipe(ctx context.Context, in io.Reader, out io.Writer, dir string, expectedGateway [32]byte) (result error) {
	if o == nil || ctx == nil || in == nil || out == nil || expectedGateway == ([32]byte{}) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !desktopPolicyRootSeparated(dir, filepath.Dir(o.store.statePath)) || !desktopPolicyRootSeparated(dir, filepath.Dir(o.store.floor.path)) || validateLocalOperatorDirectory(filepath.Dir(dir)) != nil {
		return ErrInvalidAuthority
	}
	defer func() { o.control.Lock(); o.blocked = true; o.control.Unlock() }()
	scan := bufio.NewScanner(in)
	scan.Buffer(make([]byte, 1024), commissionedGatewayMaxLine)
	enc := json.NewEncoder(out)
	var p wirepeer.RoadmapAuthorityV3Profile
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
		var c commissionedGatewayCommand
		if e := json.Unmarshal(raw, &c); e != nil {
			return ErrInvalidAuthority
		}
		canonical, e := json.Marshal(c)
		if e != nil || !bytes.Equal(raw, canonical) || c.ProfileName != wirepeer.RoadmapAuthorityV3CommissionedProfileName || c.Seq != i || len(c.Wire) > maxACPAcquireRequestBodySize {
			return ErrBindingMismatch
		}
		r := commissionedGatewayReply{ProfileName: c.ProfileName, Seq: c.Seq, Op: "rejected"}
		noPins := c.Pin == ([32]byte{}) && c.Digest == ([32]byte{})
		noOwner := c.Owner == ([32]byte{})
		noProofs := c.Row == nil && c.Applied == nil && c.Decision == nil && c.Terminal == nil && len(c.Wire) == 0
		switch c.Op {
		case "commission":
			if p.Version == "" && c.Profile != nil && c.Profile.Version == c.ProfileName && c.Profile.Gateway == expectedGateway && noPins && noOwner && noProofs && o.store.sourceV2ConfigOK(dir, sourceAuthorityV3Config(*c.Profile)) {
				roster, f, e := o.commission(ctx, *c.Profile)
				if e == nil {
					p = *c.Profile
					r.Op = "commissioned"
					r.Roster = &roster
					r.Floor = &f
				}
			}
		case "deadline":
			if p.Version != "" && c.Profile == nil && !noOwner && noPins && noProofs {
				d, e := o.gatewayDeadline(ctx, c.Owner)
				if e == nil {
					r.Op = "deadline"
					r.Deadline = d
				}
			}
		case "first":
			if p.Version != "" && c.Profile == nil && noOwner && c.Pin != ([32]byte{}) && c.Digest == ([32]byte{}) && c.Row != nil && c.Applied == nil && c.Decision == nil && c.Terminal == nil && len(c.Wire) > 0 {
				proof, f, e := o.firstGrant(ctx, dir, p, c.Pin, *c.Row, c.Wire)
				if e == nil {
					r.Op = "first"
					r.First = &proof
					r.Floor = &f
				}
			}
		case "confirm":
			if p.Version != "" && c.Profile == nil && noOwner && c.Pin != ([32]byte{}) && c.Digest == ([32]byte{}) && c.Row == nil && c.Applied != nil && c.Decision != nil && c.Terminal == nil && len(c.Wire) > 0 {
				proof, f, e := o.confirmRenewal(ctx, dir, p, c.Pin, *c.Applied, *c.Decision, c.Wire)
				if e == nil {
					r.Op = "confirmed"
					r.Outcome = &proof
					r.Floor = &f
				}
			}
		case "terminal":
			if p.Version != "" && c.Profile == nil && !noOwner && c.Pin != ([32]byte{}) && c.Digest != ([32]byte{}) && c.Row == nil && c.Applied == nil && c.Decision == nil && c.Terminal != nil && len(c.Wire) == 0 {
				if e := o.confirmTerminal(ctx, dir, p, c.Pin, *c.Terminal, c.Owner, c.Digest); e == nil {
					r.Op = "terminal"
				}
			}
		case "exit":
			if c.Profile == nil && noOwner && noPins && noProofs {
				r.Op = "bye"
				return enc.Encode(r)
			}
		}
		clear(c.Wire)
		o.control.Lock()
		blocked := o.blocked
		o.control.Unlock()
		if blocked {
			return ErrFloorInvalid
		}
		if e = enc.Encode(r); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}
