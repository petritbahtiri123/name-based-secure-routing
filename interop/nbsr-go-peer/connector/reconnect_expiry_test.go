//go:build connector_development

package connector

import "testing"

// Component fixture only: this composes existing expiry/cleanup/revalidation
// gates without claiming TLS or native signed-authority verification.
func TestReconnectAfterRegistrationExpiry(t *testing.T) {
	c, oldPeer, clock, authority := fixtureSetup(t)
	if err := c.Begin(fixtureRequest(t)); err != nil {
		t.Fatal(err)
	}
	oldOwner := *c.Owner()
	oldSession := c.session
	clock.now = oldOwner.Expires - 1
	if !c.Owner().Eligible {
		t.Fatal("registration expired before its boundary")
	}
	// Observed transport loss with unconfirmed cleanup must retain ownership.
	oldPeer.failClose = true
	if c.Close() == nil || c.Owner() == nil || c.Owner().Eligible {
		t.Fatal("loss released ownership or preserved eligibility")
	}
	clock.now = oldOwner.Expires
	body := fixtureRequest(t)
	body[1], body[14], body[15] = "renew", clock.now, oldOwner.Digest[:]
	sent := len(oldPeer.seen)
	if c.Begin(body) == nil || c.Retry() == nil || len(oldPeer.seen) != sent {
		t.Fatal("expired registration sent work")
	}
	nextSession := [16]byte{2}
	if reconnectAllowed(oldSession, nextSession, oldSession[:], c.Owner() == nil) {
		t.Fatal("unconfirmed cleanup allowed replacement")
	}
	oldPeer.failClose = false
	if c.Close() != nil || c.Owner() != nil {
		t.Fatal("cleanup did not release the old owner")
	}
	if !reconnectAllowed(oldSession, nextSession, oldSession[:], true) {
		t.Fatal("confirmed cleanup refused a fresh session")
	}
	peer := &fixturePeer{clock: clock, protocol: ALPN, identity: oldPeer.identity}
	request := fixtureRequest(t)
	request[14] = clock.now
	next, err := NewCoordinator(clock, authority, peer.identity, nextSession, request)
	if err != nil || next.Connect(&fixtureDialer{peer: peer}) != nil || next.Owner() != nil {
		t.Fatal("fresh transport must start unregistered")
	}
	// Explicit unavailable/expired fixture authority: no wire request is sent.
	authority.expiry = clock.now
	if next.Begin(request) == nil || next.Owner() != nil || len(peer.seen) != 0 {
		t.Fatal("reconnect bypassed fresh authority")
	}
	authority.expiry = clock.now + 1000
	// Replay an old-session ACCEPT through the actual receive correlation gate.
	peer.mutate = func(e *Envelope) {
		e.Kind, e.SessionID, e.RequestID, e.Body = Accept, oldSession, oldPeer.request.RequestID, oldPeer.accepted
	}
	if next.Begin(request) == nil || next.Owner() != nil {
		t.Fatal("old ACCEPT authorized the new session")
	}
	peer.mutate = nil
	if next.Retry() != nil || next.Owner() == nil || !next.Owner().Eligible {
		t.Fatal("fresh verified exchange did not restore eligibility")
	}
	if len(peer.seen) != 3 || peer.seen[2].Kind != Proof || peer.seen[2].SessionID != nextSession {
		t.Fatal("fresh proof was not required")
	}
	if next.Close() != nil || next.Owner() != nil {
		t.Fatal("final cleanup")
	}
}
