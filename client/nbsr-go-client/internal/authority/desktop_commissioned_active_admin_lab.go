//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedActiveAdminFrame struct {
	Scope, Principal [32]byte
	Command          commissionedAdminCommand
	Signature        []byte
}

func commissionedActiveScope(pre [32]byte) [32]byte {
	if pre == ([32]byte{}) {
		return [32]byte{}
	}
	return sha256.Sum256(append([]byte("NBSR-LAB-COMMISSIONED-ACTIVE-SCOPE-v1\x00"), pre[:]...))
}
func commissionedActiveAdminBytes(f commissionedActiveAdminFrame) ([]byte, error) {
	c := f.Command
	if f.Scope == ([32]byte{}) || f.Principal == ([32]byte{}) || c.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || c.Seq == 0 || c.Seq > commissionedAdminMaxCommands {
		return nil, ErrBootstrapUnauthorized
	}
	switch c.Op {
	case "status", "grant", "revoke", "exit":
	default:
		return nil, ErrBootstrapUnauthorized
	}
	b, e := json.Marshal(struct {
		Scope, Principal [32]byte
		Command          commissionedAdminCommand
	}{f.Scope, f.Principal, c})
	if e != nil || len(b) >= commissionedAdminMaxLine {
		return nil, ErrInvalidAuthority
	}
	return append([]byte("NBSR-LAB-COMMISSIONED-ACTIVE-COMMAND-v1\x00"), b...), nil
}
func verifyCommissionedActiveAdmin(f commissionedActiveAdminFrame, scope [32]byte, pins [2][32]byte, seq uint64) (string, error) {
	if scope == ([32]byte{}) || f.Scope != scope || pins[0] == ([32]byte{}) || pins[1] == ([32]byte{}) || pins[0] == pins[1] || f.Command.Seq != seq || len(f.Signature) != ed25519.SignatureSize {
		return "", ErrBootstrapUnauthorized
	}
	role := ""
	if f.Principal == pins[0] {
		role = "admin"
	} else if f.Principal == pins[1] {
		role = "auditor"
	}
	b, e := commissionedActiveAdminBytes(f)
	if e != nil {
		return "", e
	}
	defer clear(b)
	if role == "" || !ed25519.Verify(ed25519.PublicKey(f.Principal[:]), b, f.Signature) {
		return "", ErrBootstrapUnauthorized
	}
	return role, nil
}

// Live mode exclusively authenticates the private admin pipe. The operator's
// signing key is never opened by the source or supervisor. An invalid frame
// fences the source; a valid auditor request is a non-mutating rejection.
func (o *commissionedSourceAuthority) serveCommissionedActiveAdminPipe(ctx context.Context, in io.Reader, out io.Writer, scope [32]byte, pins [2][32]byte) error {
	if o == nil || ctx == nil || in == nil || out == nil || scope == ([32]byte{}) {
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
		var f commissionedActiveAdminFrame
		if e := json.Unmarshal(raw, &f); e != nil {
			return ErrInvalidAuthority
		}
		canon, e := json.Marshal(f)
		if e != nil || !bytes.Equal(raw, canon) {
			return ErrBindingMismatch
		}
		role, e := verifyCommissionedActiveAdmin(f, scope, pins, i)
		if e != nil {
			return e
		}
		r, exit, e := o.dispatchCommissionedAdmin(ctx, f.Command, role, role == "admin")
		if e != nil {
			return e
		}
		if e = enc.Encode(r); e != nil {
			return e
		}
		if exit {
			return nil
		}
	}
	return ErrInvalidAuthority
}
