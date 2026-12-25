//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	fingerprint := sha256.Sum256(b.Leaf)
	full := hex.EncodeToString(fingerprint[:])
	rb := request(splitMultiCommand{Op: "submit", Pair: &b, Capability: splitMultiCapability("B")})
	rc := request(splitMultiCommand{Op: "submit", Pair: &c, Capability: splitMultiCapability("C")})
	if rb.Op != "pending" || rc.Op != "pending" || rb.Device == rc.Device {
		t.Fatal("pending reply not independently bound")
	}
	if r := request(splitMultiCommand{Op: "pending"}); r.Op != "clients" || len(r.Clients) != 2 {
		t.Fatal("pending list not independent")
	}
	if r := request(splitMultiCommand{Op: "approve", Device: rb.Device, Code: "22222222", ApprovalFingerprint: full}); r.Op != "rejected" {
		t.Fatal("cross-device approval accepted")
	}
	if r := request(splitMultiCommand{Op: "approve", Device: rb.Device, Code: "11111111", ApprovalFingerprint: full}); r.Op != "enrolled_no_access" {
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

func TestSplitMultiControlRejectsApprovalWithoutVerifiedFingerprint(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	a, err := newSplitMultiAuthority(now, installation, 4, 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	q := splitMultiRequest(t, installation, now, "12345678")
	pending := a.dispatch(now, splitMultiCommand{Op: "submit", Pair: &q, Capability: splitMultiCapability("B")})
	if pending.Op != "pending" {
		t.Fatal("expected pending device")
	}
	if got := a.dispatch(now, splitMultiCommand{Op: "approve", Device: pending.Device, Code: "12345678"}); got.Op != "rejected" {
		t.Fatal("code-only approval must not establish verified enrollment")
	}
	if a.status(now, pending.Device).State != "pending" {
		t.Fatal("rejected approval altered pending state")
	}
	expected := sha256.Sum256(q.Leaf)
	full := hex.EncodeToString(expected[:])
	view := a.dispatch(now, splitMultiCommand{Op: "status", Device: pending.Device})
	if view.Op != "clients" || len(view.Clients) != 1 || view.Clients[0].FullFingerprint != full {
		t.Fatal("targeted pending status missing full verified fingerprint")
	}
	list := a.dispatch(now, splitMultiCommand{Op: "pending"})
	if len(list.Clients) != 1 || list.Clients[0].FullFingerprint != "" {
		t.Fatal("bulk list exposes full fingerprint")
	}
	if got := a.dispatch(now, splitMultiCommand{Op: "approve", Device: pending.Device, Code: "12345678", ApprovalFingerprint: splitMultiCapability("C")}); got.Op != "rejected" {
		t.Fatal("wrong fingerprint accepted")
	}
	if got := a.dispatch(now, splitMultiCommand{Op: "grant", Device: pending.Device, Service: serviceName}); got.Op != "rejected" {
		t.Fatal("grant before verified pairing")
	}
	if got := a.dispatch(now, splitMultiCommand{Op: "approve", Device: pending.Device, Code: "12345678", ApprovalFingerprint: full}); got.Op != "enrolled_no_access" {
		t.Fatal("correct verified pairing failed")
	}
	if _, _, _, ok := a.gate.authorize(t.Context(), q.Leaf); ok {
		t.Fatal("approval automatically granted application")
	}

}

func TestSplitMultiControlExplicitTTLExpiresOnlyOwner(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	a, err := newSplitMultiAuthority(now, installation, 4, 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	requests := []splitPairWire{splitMultiRequest(t, installation, now, "11111111"), splitMultiRequest(t, installation, now, "22222222")}
	labels := make([]string, 2)
	for i, q := range requests {
		labels[i], err = a.submit(now, q, splitPickup([]string{"B", "C"}[i]))
		if err != nil {
			t.Fatal(err)
		}
		if err = a.approve(now, labels[i], []string{"11111111", "22222222"}[i], sha256.Sum256(q.Leaf)); err != nil {
			t.Fatal(err)
		}
	}
	// Decode the future private control field without depending on a new Go type.
	var command splitMultiCommand
	raw := []byte(`{"Op":"grant","Device":"` + labels[0] + `","Service":"service.example","TTLSeconds":"2"}`)
	if err := json.Unmarshal(raw, &command); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"0", "181", "01", "-1", "8h", "18446744073709551615"} {
		bad := command
		bad.TTLSeconds = invalid
		if r := a.dispatch(now, bad); r.Op != "rejected" || a.status(now, labels[0]).State != "enrolled" {
			t.Fatalf("invalid TTL %s changed device", invalid)
		}
	}
	if r := a.dispatch(now, command); r.Op != "grant_applied" {
		t.Fatal("explicit short TTL rejected")
	}
	if a.grants[labels[0]].binding.Expires != now.Add(2*time.Second).Unix() {
		t.Fatal("explicit grant TTL was not enforced")
	}
	if _, err := a.grant(now, labels[1], serviceName); err != nil {
		t.Fatal(err)
	}
	_, target, releaseTarget, ok := a.gate.authorize(t.Context(), requests[0].Leaf)
	if !ok {
		t.Fatal("target denied early")
	}
	defer releaseTarget()
	_, sibling, releaseSibling, ok := a.gate.authorize(t.Context(), requests[1].Leaf)
	if !ok {
		t.Fatal("sibling denied early")
	}
	defer releaseSibling()
	select {
	case <-target.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("expired active stream not terminated")
	}
	if sibling.Err() != nil {
		t.Fatal("expiry affected sibling")
	}
	if _, _, _, ok := a.gate.authorize(t.Context(), requests[0].Leaf); ok {
		t.Fatal("expired new use admitted")
	}
	if a.status(time.Now(), labels[0]).State != "expired" || a.status(time.Now(), labels[1]).State != "granted" {
		t.Fatal("incorrect individual expiry status")
	}
}

func TestSplitMultiGroupGrantAtomicAndIndividualRevoke(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	a, err := newSplitMultiAuthority(now, installation, 4, 4, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	send := func(raw string) splitMultiReply {
		var cmd splitMultiCommand
		if err := json.Unmarshal([]byte(raw), &cmd); err != nil {
			t.Fatal(err)
		}
		return a.dispatch(now, cmd)
	}
	labels := make([]string, 3)
	reqs := make([]splitPairWire, 3)
	for i := range reqs {
		code := fmt.Sprintf("%08d", 2000+i)
		reqs[i] = splitMultiRequest(t, installation, now, code)
		labels[i], err = a.submit(now, reqs[i], splitPickup(code))
		if err != nil {
			t.Fatal(err)
		}
		if r := send(fmt.Sprintf(`{"Op":"assign_group","Device":%q,"Group":"finance"}`, labels[i])); r.Op == "group_assigned" {
			t.Fatal("pending identity assigned before approval")
		}
		if err = a.approve(now, labels[i], code, sha256.Sum256(reqs[i].Leaf)); err != nil {
			t.Fatal(err)
		}
	}
	for i, label := range labels {
		group := "finance"
		if i == 2 {
			group = "engineering"
		}
		r := send(fmt.Sprintf(`{"Op":"assign_group","Device":%q,"Group":%q}`, label, group))
		if r.Op != "group_assigned" {
			t.Fatal("group assignment failed", i)
		}
	}
	for i, q := range reqs {
		if _, _, _, ok := a.gate.authorize(t.Context(), q.Leaf); ok {
			t.Fatal("group assignment granted access", i)
		}
	}
	if r := send(`{"Op":"grant_group","Group":"finance","Service":"wrong.example"}`); r.Op != "rejected" {
		t.Fatal("wrong service accepted")
	}
	if a.revision != 1 {
		t.Fatal("invalid group grant mutated policy")
	}
	// Inject an invalid candidate to prove group application is atomic.
	row := a.registry.rows[labels[1]]
	saved := row.pair.leaf
	row.pair.leaf = []byte("invalid certificate")
	if r := send(`{"Op":"grant_group","Group":"finance","Service":"service.example","TTLSeconds":"30"}`); r.Op != "rejected" || a.revision != 1 || len(a.grants) != 0 {
		t.Fatal("partially applied invalid group grant")
	}
	row.pair.leaf = saved
	r := send(`{"Op":"grant_group","Group":"finance","Service":"service.example","TTLSeconds":"30"}`)
	if r.Op != "group_grant_applied" || r.Revision != 2 {
		t.Fatal("atomic two-device group grant must use one revision", r.Op, r.Revision)
	}
	if len(a.grants) != 2 {
		t.Fatal("group size not verified")
	}
	if _, _, _, ok := a.gate.authorize(t.Context(), reqs[2].Leaf); ok {
		t.Fatal("outside group access")
	}
	_, activeB, releaseB, ok := a.gate.authorize(t.Context(), reqs[0].Leaf)
	if !ok {
		t.Fatal("B denied")
	}
	defer releaseB()
	_, activeC, releaseC, ok := a.gate.authorize(t.Context(), reqs[1].Leaf)
	if !ok {
		t.Fatal("C denied")
	}
	defer releaseC()
	if _, err = a.revoke(now, labels[0]); err != nil {
		t.Fatal(err)
	}
	if activeB.Err() == nil || activeC.Err() != nil {
		t.Fatal("individual revoke did not isolate")
	}
	if r = send(`{"Op":"grant_group","Group":"finance","Service":"service.example"}`); r.Op == "group_grant_applied" {
		t.Fatal("repeated group grant revived or replaced protected grant")
	}
	if _, _, _, ok = a.gate.authorize(t.Context(), reqs[0].Leaf); ok {
		t.Fatal("group resurrected individually revoked device")
	}
	if activeC.Err() != nil {
		t.Fatal("group retry interrupted existing use")
	}
	if _, err = a.grant(now, labels[2], serviceName); err != nil {
		t.Fatal(err)
	}
	_, outside, releaseOutside, ok := a.gate.authorize(t.Context(), reqs[2].Leaf)
	if !ok {
		t.Fatal("independent group denied")
	}
	defer releaseOutside()
	r = send(`{"Op":"revoke_group","Group":"finance"}`)
	if r.Op != "group_revoked" || activeC.Err() == nil || outside.Err() != nil {
		t.Fatal("group revoke affected wrong scope", r.Op)
	}
}
