//go:build roadmap_join && connector_development && stage6_quic && stage11_quic && roadmap_restart_lab

package wirepeer

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

func TestStage11RestartLabWorker(t *testing.T) {
	RoadmapRestartLabWorker(t)
}

func TestRoadmapLabRestartAcrossProcess(t *testing.T) {
	var wire [2][]byte
	var proofs [2]ed25519.PrivateKey
	var issuers [2]ed25519.PublicKey
	epoch := uint64(time.Now().Unix())
	for i := range wire {
		pub, proof, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pol, grant, err := issueIngress(epoch, pub)
		if err != nil {
			t.Fatal(err)
		}
		wire[i], proofs[i], issuers[i] = grant, proof, pol.issuer
	}
	assertRestartLab(t, runRestartLab(t, epoch, wire, proofs, issuers, false))
}

func TestRoadmapLabRestartProofBoundToStartup(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	boot := restartLabBootstrap{PublicKey: pub, Floor: 2, Origin: netip.MustParseAddrPort("127.0.0.1:8080"), Grants: [2][32]byte{{'A'}, {'B'}}}
	source := restartLabAuthority{signer: priv, grants: boot.Grants, revision: 1, origin: boot.Origin}
	if source.revoke(boot.Grants[1]) || !source.revoke(boot.Grants[0]) || source.revoke(boot.Grants[0]) {
		t.Fatal("lab authority accepted an out-of-scope or repeated decision")
	}
	nonce := [32]byte{7}
	good := source.view(nonce, 100)
	if !good.RevokedA || !boot.verify(good, nonce, 101) {
		t.Fatal("fresh view rejected")
	}
	for _, tc := range []struct {
		name   string
		change func(*restartLabBootstrap, *restartLabView, *[32]byte, *uint64)
	}{
		{"different startup", func(_ *restartLabBootstrap, _ *restartLabView, n *[32]byte, _ *uint64) { n[0]++ }},
		{"expired", func(_ *restartLabBootstrap, _ *restartLabView, _ *[32]byte, n *uint64) { *n = 108 }},
		{"below floor", func(b *restartLabBootstrap, _ *restartLabView, _ *[32]byte, _ *uint64) { b.Floor++ }},
		{"wrong grant set", func(b *restartLabBootstrap, _ *restartLabView, _ *[32]byte, _ *uint64) { b.Grants[0][0]++ }},
		{"wrong application", func(b *restartLabBootstrap, _ *restartLabView, _ *[32]byte, _ *uint64) {
			b.Origin = netip.MustParseAddrPort("127.0.0.1:8081")
		}},
		{"invalid signature", func(_ *restartLabBootstrap, v *restartLabView, _ *[32]byte, _ *uint64) { v.Signature = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, v, n, now := boot, good, nonce, uint64(101)
			tc.change(&b, &v, &n, &now)
			if b.verify(v, n, now) {
				t.Fatal("invalid startup state was not rejected")
			}
		})
	}
}
