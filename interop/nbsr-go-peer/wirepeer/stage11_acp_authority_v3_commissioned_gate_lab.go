//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"time"
)

// The commissioned roster is a fresh, empty authority, not a restart path.
// Reopening an issued or terminal head requires a separate recovery protocol.
func (g *liveLabGate) installAuthorityV3Commissioned(s authorityV3Store, p compactRetentionProfileV3, external [32]byte) error {
	r := g.authorityV3Renewal
	if p.Version != authorityV3CommissionedProfileName || r == nil || r.Store != s || r.Profile != p || len(r.Key) != ed25519.PrivateKeySize || [32]byte(r.Key.Public().(ed25519.PublicKey)) != p.Gateway || g.renewal != nil || g.cold != nil || g.compactAdmissionV3 != nil || g.capacity != int(p.OwnerCount) || g.installation != p.Installation || len(g.operator) != 32 || [32]byte(g.operator) != p.Operator || coldScopeDigest(g.routeScope()) != p.GatewayScope || g.routeScope().service != p.Service {
		return errLiveLab
	}
	r.control.Lock()
	defer r.control.Unlock()
	st, e := s.read(p, external)
	if e != nil || st.Revision != 1 || len(st.Replay) != 0 {
		return errLiveLab
	}
	for i := 0; i < int(p.OwnerCount); i++ {
		if !authorityV3Placeholder(p, st.rows()[i]) || st.rows()[i].Terminal {
			return errLiveLab
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authorityV3Live != nil || g.revision != 0 || len(g.pins) != 0 || len(g.active) != 0 || g.floor != "" {
		return errLiveLab
	}
	g.authorityV3Live = &authorityV3LiveGate{p, external, st}
	g.revision = st.Revision
	g.pins = make(map[[32]byte]liveBinding, int(p.OwnerCount))
	return nil
}

// The signed source row authorizes exactly one initial grant. Verify the
// actual issuer-signed wire and TLS leaf, commit durable CAS, then expose just
// that device. Never rebuild sibling bindings, leases or sessions.
func (g *liveLabGate) issueAuthorityV3Commissioned(grant authorityV3FirstGrant, f RoadmapACPRetentionFloorV2, a authorityV3LiveArtifact) error {
	r := g.authorityV3Renewal
	if r == nil || r.Profile.Version != authorityV3CommissionedProfileName {
		return errLiveLab
	}
	r.control.Lock()
	defer r.control.Unlock()
	b := a.Binding
	row := grant.Body.Row
	i := authorityV3Index(r.Profile, row.Owner)
	g.mu.Lock()
	current := g.authorityV3Live
	if current == nil || current.Profile != r.Profile || i < 0 || r.spent[i] || r.leases[i] != nil || r.pendingFence[i] || g.pins[row.Device].Leaf != nil || len(g.pins) >= g.capacity {
		g.mu.Unlock()
		return errLiveLab
	}
	g.mu.Unlock()
	now := time.Now()
	if !authorityV3FirstGrantOK(r.Profile, current.State, current.Pin, grant.Body, f, now.Unix()) || !authorityV3Verify(authorityV3FirstGrantDomain, grant.Body, grant.Signature, r.Profile.Source, renewalLabMaxBody) || b.ACPOwner == nil || *b.ACPOwner != row.Owner || row.Device != sha256.Sum256(b.Leaf) || row.Proof != b.Proof || row.Current != b.Digest || row.Deadline != b.Expires || len(b.Leaf) == 0 || len(b.Leaf) > 4096 {
		return errLiveLab
	}
	leaf, e := x509.ParseCertificate(b.Leaf)
	if e != nil || leaf.IsCA || leaf.VerifyHostname(g.routeScope().sourceEdge) != nil || now.Before(leaf.NotBefore) || row.HardDeadline > leaf.NotAfter.Unix() {
		return errLiveLab
	}
	candidate, e := verifyACPCandidate(a.Grant, ed25519.PublicKey(r.Profile.Issuer[:]), g.routeScope(), r.Profile.Policy, b.Proof, now)
	if e != nil || candidate.Digest != row.Current || int64(candidate.ExpiresAt) != row.Deadline || int64(candidate.NotBefore) != grant.Body.IssuedAt {
		return errLiveLab
	}
	pin, e := r.Store.issueCommissioned(r.Profile, current.Pin, grant, f, time.Now().Unix(), r.Key)
	if e != nil {
		return e
	}
	st, e := r.Store.read(r.Profile, pin)
	if e != nil || st.Previous != current.Pin || st.Revision != grant.Body.Revision || st.rows()[i] != row || !st.allows(row.Owner, row.Device, row.Proof, row.Current, time.Now().Unix(), true) {
		return errLiveLab
	}
	owner := row.Owner
	b.ACPOwner = &owner
	b.Leaf = bytes.Clone(b.Leaf)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authorityV3Live != current || r.spent[i] || r.leases[i] != nil || r.pendingFence[i] || g.pins[row.Device].Leaf != nil || !st.allows(row.Owner, row.Device, row.Proof, row.Current, time.Now().Unix(), true) {
		return errLiveLab
	}
	g.pins[row.Device] = b
	g.authorityV3Live = &authorityV3LiveGate{r.Profile, pin, st}
	g.revision = st.Revision
	expiry := time.Unix(b.Expires, 0)
	if expiry.After(g.expiry) {
		g.expiry = expiry
	}
	return nil
}
