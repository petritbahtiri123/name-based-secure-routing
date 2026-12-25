//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"sync/atomic"
	"time"
)

const coldBootWithdrawalDomain = "NBSR isolated cold ACP current grant withdrawal v1\x00"

type coldBootWithdrawalBody struct {
	Anchor                     coldRestartPin
	BootChallenge              [16]byte
	Owner, Leaf, Proof, Digest [32]byte
	Expires                    int64
	Generation                 uint64
}
type coldBootWithdrawalReceipt struct {
	Body      coldBootWithdrawalBody
	Signature [64]byte
}

// Trusted local lab harness delivers separately expected context from the
// prior signed snapshot, and the independently signed cold acknowledgement.
type RoadmapACPColdWithdrawalContext struct {
	Expected coldBootWithdrawalBody
	Receipt  coldBootWithdrawalReceipt
	Pin      [32]byte
}
type RoadmapACPColdFreshDecision = coldFreshAdmissionProof

func RoadmapACPColdFreshSigningBytes(p RoadmapACPColdFreshDecision) ([]byte, error) {
	return coldFreshSigningBytes(p)
}

type RoadmapACPColdHooks struct {
	Policy    [32]byte
	Recover   func(context.Context, RoadmapACPColdWithdrawalContext) ([]byte, error)
	SignFresh func(context.Context, RoadmapACPColdFreshDecision) ([]byte, error)
}

func validColdBootWithdrawal(b coldBootWithdrawalBody) bool {
	return b.Anchor.Installation != ([16]byte{}) && b.Anchor.ReceiptPin != ([32]byte{}) && b.Anchor.Revision > 0 && b.Anchor.Snapshot != ([32]byte{}) && b.Anchor.Checkpoint != ([32]byte{}) &&
		b.BootChallenge != ([16]byte{}) && b.Owner != ([32]byte{}) && b.Leaf != ([32]byte{}) && b.Proof != ([32]byte{}) && b.Digest != ([32]byte{}) && b.Expires > 0 && b.Generation == 1 && !b.Anchor.Renewable
}
func VerifyRoadmapACPColdWithdrawal(r RoadmapACPColdWithdrawalContext) error {
	if !validColdBootWithdrawal(r.Expected) || r.Pin != r.Expected.Anchor.ReceiptPin || r.Receipt.Body != r.Expected {
		return errLiveLab
	}
	msg, e := renewalLabSigningBytes(coldBootWithdrawalDomain, r.Receipt.Body)
	if e != nil || !ed25519.Verify(r.Pin[:], msg, r.Receipt.Signature[:]) {
		return errLiveLab
	}
	return nil
}
func coldBootBody(p coldRestartPin, challenge [16]byte, b liveBinding) (coldBootWithdrawalBody, error) {
	x, ok := coldAdmissionFor(b)
	if !ok {
		return coldBootWithdrawalBody{}, errLiveLab
	}
	return coldBootWithdrawalBody{Anchor: p, BootChallenge: challenge, Owner: x.Owner, Leaf: x.Leaf, Proof: x.Proof, Digest: x.Digest, Expires: x.Expires, Generation: 1}, nil
}

// Only a current pin proven by the exact old operator-signed checkpoint
// snapshot can obtain this boot acknowledgement; arbitrary retired markers
// or prepared-but-unapplied candidates cannot. This does not resolve an
// uncertain two-grant lineage and never restores the old grant.
func (g *liveLabGate) signColdBootWithdrawal(b coldBootWithdrawalBody, prior liveSnapshot, signature []byte) (coldBootWithdrawalReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !validColdBootWithdrawal(b) || g.cold == nil || !g.cold.recovered || g.cold.invalid || g.cold.renewable ||
		b.Anchor != g.cold.pin || b.BootChallenge != g.cold.challenge || g.revision != b.Anchor.Revision ||
		len(g.pins) != 0 || len(g.active) != 0 || !g.retired[b.Digest] || g.cold.bootWithdrawn[b.Digest] || len(g.cold.bootWithdrawn) >= g.capacity ||
		prior.Installation != g.installation || prior.Service != g.routeScope().service || prior.Revision != g.revision {
		return coldBootWithdrawalReceipt{}, errLiveLab
	}
	raw, e := json.Marshal(prior)
	if e != nil || sha256.Sum256(raw) != b.Anchor.Snapshot || !ed25519.Verify(g.operator, append([]byte(liveLabTag), raw...), signature) {
		return coldBootWithdrawalReceipt{}, errLiveLab
	}
	matched := false
	for _, p := range prior.Routes {
		exact, e := coldBootBody(b.Anchor, b.BootChallenge, p)
		if e == nil && exact == b {
			matched = true
		}
	}
	if !matched {
		return coldBootWithdrawalReceipt{}, errLiveLab
	}
	rev, sum, e := readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if e != nil || rev != b.Anchor.Revision || sum != b.Anchor.Snapshot {
		return coldBootWithdrawalReceipt{}, errLiveLab
	}
	checkpoint, e := readColdCheckpoint(g.cold.dir)
	if e != nil || sha256.Sum256(checkpoint) != b.Anchor.Checkpoint {
		return coldBootWithdrawalReceipt{}, errLiveLab
	}
	msg, e := renewalLabSigningBytes(coldBootWithdrawalDomain, b)
	if e != nil {
		return coldBootWithdrawalReceipt{}, e
	}
	if g.cold.bootWithdrawn == nil {
		g.cold.bootWithdrawn = make(map[[32]byte]bool, g.capacity)
	}
	g.cold.bootWithdrawn[b.Digest] = true
	return coldBootWithdrawalReceipt{Body: b, Signature: [64]byte(ed25519.Sign(g.withdrawalSigner, msg))}, nil
}

func RoadmapSharedACPColdRestart(ctx context.Context, root string, issuer [32]byte, ids [][32]byte, target int,
	issue func(context.Context, [32]byte, [32]byte) ([]byte, error),
	before, confirmed func(context.Context, [32]byte, [32]byte) error, hooks RoadmapACPColdHooks) error {
	if hooks.Policy == ([32]byte{}) || hooks.Recover == nil || hooks.SignFresh == nil {
		return errLiveLab
	}
	return roadmapSharedACPAdmission(ctx, root, issuer, ids, target, issue, before, confirmed, nil, &hooks)
}

// Joined actual ACP source lifecycle. Existing different-PID cold fixture
// separately demonstrates independent listener process. Here the new gate
// is reopened from its signed journal in the owned joined test process.
func exerciseRoadmapACPColdRestart(ctx context.Context, g *liveLabGate, server tls.Certificate, issuer [32]byte, operator ed25519.PrivateKey,
	oldGateway *liveGatewayFixture, origin netip.AddrPort, clients []*liveClientFixture, bindings []liveBinding, prior liveSnapshot, target int,
	hits *atomic.Int32, hooks RoadmapACPColdHooks) (result error) {
	// oldGateway already closed by the caller, so this helper cannot
	// accidentally use or restore traffic through the earlier listener.
	if oldGateway == nil {
		return errLiveLab
	}
	anchor, e := g.coldPin()
	if e != nil {
		return e
	}
	scope := g.routeScope()
	freshGate := &liveLabGate{installation: g.installation, operator: g.operator, floor: g.floor, capacity: g.capacity, commissioned: &scope}
	if _, e = freshGate.enablePinnedWithdrawalReceipts(g.withdrawalSigner, anchor.ReceiptPin); e != nil {
		return e
	}
	defer clear(freshGate.withdrawalSigner)
	if e = freshGate.restoreColdJournal(g.cold.dir, anchor); e != nil {
		return e
	}
	gateway, e := bindLiveGatewayAt(ctx, freshGate, netip.MustParseAddrPort("127.0.0.1:0"), server, issuer, origin, nil)
	if e != nil {
		return e
	}
	defer func() {
		if e := gateway.close(); result == nil {
			result = e
		}
	}()
	for _, c := range clients {
		c.client.Transport.ready.Endpoint = gateway.listener.Addr().String()
		if !sharedACPDenied(ctx, c) {
			return fmt.Errorf("old ACP grant after restart: %w", errLiveLab)
		}
	}
	sign := func(s liveSnapshot) ([]byte, error) {
		raw, e := json.Marshal(s)
		if e != nil {
			return nil, e
		}
		return ed25519.Sign(operator, append([]byte(liveLabTag), raw...)), nil
	}
	oldSig, e := sign(prior)
	if e != nil {
		return e
	}
	if freshGate.apply(prior, oldSig) == nil {
		return errLiveLab
	}
	sibling := bindings[1-target]
	expected, e := coldBootBody(anchor, freshGate.coldRecoveryChallenge(), sibling)
	if e != nil {
		return e
	}
	bad, e := coldBootBody(anchor, expected.BootChallenge, bindings[target])
	if e != nil {
		return e
	}
	if _, e = freshGate.signColdBootWithdrawal(bad, prior, oldSig); e == nil {
		return fmt.Errorf("arbitrary retired grant acknowledged: %w", errLiveLab)
	}
	receipt, e := freshGate.signColdBootWithdrawal(expected, prior, oldSig)
	if e != nil {
		return e
	}
	evidence := RoadmapACPColdWithdrawalContext{Expected: expected, Receipt: receipt, Pin: anchor.ReceiptPin}
	if VerifyRoadmapACPColdWithdrawal(evidence) != nil {
		return errLiveLab
	}
	forged := evidence
	forged.Expected.Owner[0] ^= 1
	if VerifyRoadmapACPColdWithdrawal(forged) == nil {
		return errLiveLab
	}
	forged = evidence
	forged.Receipt.Signature[0] ^= 1
	if VerifyRoadmapACPColdWithdrawal(forged) == nil {
		return errLiveLab
	}
	for _, bad := range []RoadmapACPColdWithdrawalContext{
		func() RoadmapACPColdWithdrawalContext { x := evidence; x.Expected.BootChallenge[0] ^= 1; return x }(),
		func() RoadmapACPColdWithdrawalContext { x := evidence; x.Expected.Digest[0] ^= 1; return x }(),
		func() RoadmapACPColdWithdrawalContext { x := evidence; x.Pin[0] ^= 1; return x }(),
	} {
		if VerifyRoadmapACPColdWithdrawal(bad) == nil {
			return errLiveLab
		}
	}
	if _, e = freshGate.signColdBootWithdrawal(expected, prior, oldSig); e == nil {
		return errLiveLab
	}
	wire, e := hooks.Recover(ctx, evidence)
	if e != nil {
		return e
	}
	defer clear(wire)
	grant, e := verifyACPCandidate(wire, issuer[:], scope, hooks.Policy, sibling.Proof, time.Now())
	if e != nil || grant.Digest == sibling.Digest {
		return errLiveLab
	}
	fresh := sibling
	fresh.Digest = grant.Digest
	fresh.Expires = int64(grant.ExpiresAt)
	proof, e := freshGate.coldAdmissionProof(fresh)
	if e != nil {
		return e
	}
	signature, e := hooks.SignFresh(ctx, proof)
	if e != nil {
		return e
	}
	if e = freshGate.prepareColdAdmission(fresh, wire, signature); e != nil {
		return e
	}
	challenge := freshGate.coldRecoveryChallenge()
	next := prior
	next.Revision++
	next.Recovery = &challenge
	next.Expires = time.Now().Add(time.Minute).Unix()
	next.Routes = []liveBinding{fresh}
	sig, e := sign(next)
	if e != nil || freshGate.apply(next, sig) != nil {
		return errLiveLab
	}
	c := clients[1-target]
	c.client.Transport.policy.digest = fresh.Digest
	c.client.Transport.wire = wire
	stream, e := splitMultiOpen(ctx, c.client, fmt.Sprintf("%032x", 3))
	if e != nil {
		return e
	}
	defer stream.close()
	application, e := io.ReadAll(stream.body)
	if e != nil || string(application) != "R" || hits.Load() != 3 || !sharedACPDenied(ctx, clients[target]) {
		return errLiveLab
	}
	return nil
}
