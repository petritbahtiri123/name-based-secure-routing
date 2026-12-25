//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"time"
)

// Independent V3 static admission bridge. No V2 floor or snapshot is applied.
// A renewable V3 transport must later establish a genuine session binding;
// this path only admits unbound generation-one source grants, never a
// previously renewed session from checkpoint. Verification is outside g.mu.
type authorityV3LiveGate struct {
	Profile compactRetentionProfileV3
	Pin     [32]byte
	State   authorityV3State
}
type authorityV3LiveArtifact struct {
	Binding liveBinding
	Grant   []byte
}

func (g *liveLabGate) installAuthorityV3Static(s authorityV3Store, p compactRetentionProfileV3, external [32]byte, artifacts []authorityV3LiveArtifact) error {
	// Commissioning requires its own verified activation bridge, not the
	// immutable static installer or a legacy transport fallback.
	if p.Version == authorityV3CommissionedProfileName {
		return errLiveLab
	}
	st, e := s.read(p, external)
	if e != nil {
		return e
	}
	if g.renewal != nil || g.cold != nil || g.compactAdmissionV3 != nil || g.capacity != int(p.OwnerCount) || g.installation != p.Installation || [32]byte(g.operator) != p.Operator || coldScopeDigest(g.routeScope()) != p.GatewayScope || g.routeScope().service != p.Service {
		return errLiveLab
	}
	now := time.Now()
	next := map[[32]byte]liveBinding{}
	var expiry time.Time
	for _, a := range artifacts {
		b := a.Binding
		if b.ACPOwner == nil {
			return errLiveLab
		}
		i := authorityV3Index(p, *b.ACPOwner)
		if i < 0 {
			return errLiveLab
		}
		row := st.rows()[i]
		if row.Terminal || row.Generation != 1 || row.Binding != ([32]byte{}) || row.Session != ([16]byte{}) || row.Channel != ([16]byte{}) || row.Pending != (acpSuccessorDecision{}) ||
			row.Device != sha256.Sum256(b.Leaf) || row.Proof != b.Proof || row.Current != b.Digest || row.Deadline != b.Expires || !st.allows(row.Owner, row.Device, row.Proof, row.Current, now.Unix(), true) {
			return errLiveLab
		}
		leaf, e := x509.ParseCertificate(b.Leaf)
		if e != nil || leaf.IsCA || len(b.Leaf) > 4096 || leaf.VerifyHostname(g.routeScope().sourceEdge) != nil || b.Expires > leaf.NotAfter.Unix() {
			return errLiveLab
		}
		grant, e := verifyACPCandidate(a.Grant, ed25519.PublicKey(p.Issuer[:]), g.routeScope(), p.Policy, b.Proof, now)
		if e != nil || grant.Digest != b.Digest || int64(grant.ExpiresAt) != b.Expires || next[row.Device].Leaf != nil {
			return errLiveLab
		}
		owner := *b.ACPOwner
		b.ACPOwner = &owner
		b.Leaf = bytes.Clone(b.Leaf)
		next[row.Device] = b
		until := time.Unix(b.Expires, 0)
		if until.After(expiry) {
			expiry = until
		}
	}
	for _, r := range st.rows() {
		if r.Owner != ([32]byte{}) && !r.Terminal {
			if _, ok := next[r.Device]; !ok {
				return errLiveLab
			}
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	prev := g.authorityV3Live
	if r := g.authorityV3Renewal; r != nil && (prev != nil || r.Store != s || r.Profile != p || len(r.Key) != ed25519.PrivateKeySize || [32]byte(r.Key.Public().(ed25519.PublicKey)) != p.Gateway) {
		return errLiveLab
	}
	if prev == nil {
		if g.revision != 0 || len(g.pins) != 0 {
			return errLiveLab
		}
	} else {
		if prev.Profile != p || st.Previous != prev.Pin || st.Revision != prev.State.Revision+1 || !bytes.Equal(st.Replay, prev.State.Replay) || st.SourceFloor != prev.State.SourceFloor || st.SourceCheckpoint != prev.State.SourceCheckpoint {
			return errLiveLab
		}
		// Static bridge accepts only selective signed terminal removal,
		// not addition, substitution or any renewed session.
		for device, b := range next {
			old, ok := g.pins[device]
			if !ok || old.Digest != b.Digest || old.Proof != b.Proof || old.Expires != b.Expires || !sameLiveOwner(old.ACPOwner, b.ACPOwner) {
				return errLiveLab
			}
		}
		removed := 0
		for i, r := range prev.State.rows() {
			n := st.rows()[i]
			if r.Terminal || !n.Terminal {
				if r != n {
					return errLiveLab
				}
				continue
			}
			r.Terminal = true
			removed++
			if r != n {
				return errLiveLab
			}
		}
		if removed != 1 {
			return errLiveLab
		}
	}
	for _, old := range g.pins {
		if _, ok := next[sha256.Sum256(old.Leaf)]; ok {
			continue
		}
		for cancel := range g.active[old.Digest] {
			(*cancel)()
		}
		delete(g.active, old.Digest)
	}
	g.authorityV3Live = &authorityV3LiveGate{Profile: p, Pin: external, State: st}
	g.revision = st.Revision
	g.pins = next
	g.expiry = expiry
	return nil
}
func (g *liveLabGate) authorityV3StaticPermitsLocked(b liveBinding) bool {
	if g.authorityV3Live == nil {
		return true
	}
	if b.ACPOwner == nil {
		return false
	}
	if r := g.authorityV3Renewal; r != nil {
		i := authorityV3Index(r.Profile, *b.ACPOwner)
		if i < 0 || r.spent[i] || r.leases[i] != nil || g.authorityV3Live.State.rows()[i].Binding != ([32]byte{}) {
			return false
		}
	}
	return g.authorityV3Live.State.allows(*b.ACPOwner, sha256.Sum256(b.Leaf), b.Proof, b.Digest, time.Now().Unix(), true)
}
