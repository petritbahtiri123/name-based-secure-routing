//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"testing"
)

func TestCommissionedActiveAdminSignature(t *testing.T) {
	adminPub, admin, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(admin)
	auditPub, auditor, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(auditor)
	pins := [2][32]byte{[32]byte(adminPub), [32]byte(auditPub)}
	scope := commissionedActiveScope(bytes32ForSeed(0x81))
	cmd := commissionedAdminCommand{Profile: wirepeer.RoadmapAuthorityV3CommissionedProfileName, Seq: 1, Op: "grant", Owner: bytes32ForSeed(0x82), Service: "service.internal", TTLSeconds: 30, ExpectedRevision: 1}
	sign := func(c commissionedAdminCommand, pub [32]byte, key ed25519.PrivateKey) commissionedActiveAdminFrame {
		f := commissionedActiveAdminFrame{Scope: scope, Principal: pub, Command: c}
		raw, e := commissionedActiveAdminBytes(f)
		if e != nil {
			t.Fatal(e)
		}
		f.Signature = ed25519.Sign(key, raw)
		return f
	}
	adminFrame := sign(cmd, pins[0], admin)
	if role, e := verifyCommissionedActiveAdmin(adminFrame, scope, pins, 1); e != nil || role != "admin" {
		t.Fatal("admin proof", e)
	}
	if _, e := verifyCommissionedActiveAdmin(adminFrame, scope, pins, 2); e == nil {
		t.Fatal("replayed sequence")
	}
	if _, e := verifyCommissionedActiveAdmin(adminFrame, commissionedActiveScope(bytes32ForSeed(0x83)), pins, 1); e == nil {
		t.Fatal("cross scope")
	}
	forged := sign(cmd, pins[0], auditor)
	if _, e := verifyCommissionedActiveAdmin(forged, scope, pins, 1); e == nil {
		t.Fatal("forged role")
	}
	tampered := adminFrame
	tampered.Command.TTLSeconds++
	if _, e := verifyCommissionedActiveAdmin(tampered, scope, pins, 1); e == nil {
		t.Fatal("altered command")
	}
	auditFrame := sign(cmd, pins[1], auditor)
	role, e := verifyCommissionedActiveAdmin(auditFrame, scope, pins, 1)
	if e != nil || role != "auditor" {
		t.Fatal("auditor proof", e)
	}
	var source commissionedSourceAuthority
	reply, exit, e := source.dispatchCommissionedAdmin(context.Background(), cmd, role, false)
	if e != nil || exit || reply.Op != "rejected" {
		t.Fatal("auditor mutation", e)
	}
	exitCmd := commissionedAdminCommand{Profile: cmd.Profile, Seq: 2, Op: "exit"}
	reply, exit, e = source.dispatchCommissionedAdmin(context.Background(), exitCmd, role, false)
	if e != nil || exit || reply.Op != "rejected" {
		t.Fatal("auditor exited live source", e)
	}
	reply, exit, e = source.dispatchCommissionedAdmin(context.Background(), exitCmd, "admin", true)
	if e != nil || !exit || reply.Op != "bye" {
		t.Fatal("authorized exit", e)
	}
}
