//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import "testing"

func TestCompactV3AdmissionNoImplicitBootstrap(t *testing.T) {
	p := compactV3TestProfile()
	g := &liveLabGate{compactAdmissionV3: &compactV3AdmissionGate{profile: p}}
	owner := p.Owners[0]
	b := liveBinding{Leaf: []byte("synthetic"), Proof: [32]byte{8}, Digest: [32]byte{9}, Expires: 100, ACPOwner: &owner}
	if g.compactPermitsV3Locked(b) {
		t.Fatal("unknown owner implicitly admitted")
	}
	if !g.compactAdmissionV3.commission(b, 2) {
		t.Fatal("exact initial commissioning")
	}
	if !g.compactPermitsV3Locked(b) {
		t.Fatal("initial exact binding rejected")
	}
	fake := b
	fake.Digest[0] ^= 1
	if g.compactPermitsV3Locked(fake) {
		t.Fatal("unconfirmed successor admitted")
	}
	if g.compactAdmissionV3.commission(fake, 3) {
		t.Fatal("initial binding replaced")
	}
	g.compactAdmissionV3.remove(owner)
	if g.compactPermitsV3Locked(b) || g.compactAdmissionV3.commission(b, 4) {
		t.Fatal("revoked owner revived")
	}
}
