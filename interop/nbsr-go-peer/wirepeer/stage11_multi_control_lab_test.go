//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"encoding/hex"
	"testing"
	"time"
)

func splitMultiCapability(label string) string {
	digest := splitPickup(label)
	return hex.EncodeToString(digest[:])
}

func TestSplitMultiControlDispatch(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	a, err := newSplitMultiAuthority(now, installation, 4, 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	request := func(msg splitMultiCommand) splitMultiReply { return a.dispatch(now, msg) }
	b := splitMultiRequest(t, installation, now, "11111111")
	c := splitMultiRequest(t, installation, now, "22222222")
	rb := request(splitMultiCommand{Op: "submit", Pair: &b, Capability: splitMultiCapability("B")})
	rc := request(splitMultiCommand{Op: "submit", Pair: &c, Capability: splitMultiCapability("C")})
	if rb.Op != "pending" || rc.Op != "pending" || rb.Device == rc.Device {
		t.Fatal("pending reply not independently bound")
	}
	if r := request(splitMultiCommand{Op: "pending"}); r.Op != "clients" || len(r.Clients) != 2 {
		t.Fatal("pending list not independent")
	}
	if r := request(splitMultiCommand{Op: "approve", Device: rb.Device, Code: "22222222"}); r.Op != "rejected" {
		t.Fatal("cross-device approval accepted")
	}
	if r := request(splitMultiCommand{Op: "approve", Device: rb.Device, Code: "11111111"}); r.Op != "enrolled_no_access" {
		t.Fatal("valid approval failed")
	}
	if r := request(splitMultiCommand{Op: "grant", Device: rb.Device, Service: serviceName}); r.Op != "grant_applied" || len(r.Grant) != 0 || r.Revision != 2 {
		t.Fatal("operator must not receive raw grant")
	}
	if r := request(splitMultiCommand{Op: "take", Device: rb.Device, Capability: splitMultiCapability("C")}); r.Op != "unavailable" {
		t.Fatal("cross-owner pickup accepted")
	}
	if r := request(splitMultiCommand{Op: "take", Device: rb.Device, Capability: splitMultiCapability("B")}); r.Op != "grant" || len(r.Grant) == 0 {
		t.Fatal("owner pickup failed")
	}
	if r := request(splitMultiCommand{Op: "take", Device: rb.Device, Capability: splitMultiCapability("B")}); r.Op != "unavailable" {
		t.Fatal("replayed pickup accepted")
	}
	if r := request(splitMultiCommand{Op: "revoke", Device: "unknown"}); r.Op != "rejected" {
		t.Fatal("unknown revoke did not safely reject")
	}
	if r := request(splitMultiCommand{Op: "status", Device: rc.Device}); r.Op != "clients" || len(r.Clients) != 1 || r.Clients[0].State != "pending" {
		t.Fatal("sibling pending altered")
	}
	if r := request(splitMultiCommand{Op: "revoke", Device: rb.Device}); r.Op != "revoked" || r.Revision != 3 {
		t.Fatal("target revoke did not apply")
	}
	if r := request(splitMultiCommand{Op: "revoke", Device: rb.Device}); r.Op != "rejected" {
		t.Fatal("repeated revoke did not reject")
	}
	if r := request(splitMultiCommand{Op: "list"}); r.Op != "clients" || len(r.Clients) != 2 {
		t.Fatal("invalid operation killed authority")
	}
	if r := request(splitMultiCommand{Op: "not-an-operation"}); r.Op != "unavailable" {
		t.Fatal("unsupported operation accepted")
	}
}
