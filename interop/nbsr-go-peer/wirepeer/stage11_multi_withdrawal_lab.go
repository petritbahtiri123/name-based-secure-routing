//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"time"
)

// This receipt is an opt-in, in-process synthetic lab contract, not a new
// protocol message. Device identifies the verified leaf of this fixture only;
// it must not be substituted for ACP enrollment identity in a real bridge.
const withdrawalLabReceiptDomain = "NBSR isolated gateway withdrawal receipt v1\x00"

type withdrawalLabIntent struct {
	Installation, Challenge   [16]byte
	Device, Digest, ACPDevice [32]byte
	Generation, Revision      uint64
}

type withdrawalLabReceiptBody struct {
	Intent   withdrawalLabIntent
	Revision uint64
	Snapshot [32]byte
}

type withdrawalLabReceipt struct {
	Body      withdrawalLabReceiptBody
	Signature [64]byte
}

// Enable only for an isolated shared gateway. The private signing key stays
// with the gate, and the returned public key is its independently pinned
// verifier key. No operator or grant-signing key is reused.
func (g *liveLabGate) enableWithdrawalReceipts() (ed25519.PublicKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.capacity == 0 || (g.renewal == nil && g.commissioned == nil) || len(g.withdrawalSigner) != 0 {
		return nil, errLiveLab
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	g.withdrawalSigner = private
	return pub, nil
}

func validWithdrawalLabIntent(intent withdrawalLabIntent) bool {
	return intent.Installation != ([16]byte{}) && intent.Challenge != ([16]byte{}) &&
		intent.Device != ([32]byte{}) && intent.Digest != ([32]byte{}) &&
		intent.Generation > 0 && intent.Generation <= splitMultiMaxRevisions &&
		intent.Revision > 0 && intent.Revision < splitMultiMaxRevisions
}

// A preview can be taken only for the exact currently applied pin, never a
// previously retired renewal predecessor. Called under the authority's
// mutation lock, so no concurrent authority change can cross the preview.
func (g *liveLabGate) checkWithdrawal(intent withdrawalLabIntent) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	pin, ok := g.pins[intent.Device]
	if !validWithdrawalLabIntent(intent) || intent.Installation != g.installation ||
		len(g.withdrawalSigner) != ed25519.PrivateKeySize || g.withdrawalPending != nil || !ok || pin.Digest != intent.Digest ||
		g.revision != intent.Revision || g.retired[intent.Digest] ||
		!time.Now().Before(g.bindingDeadlineLocked(pin)) {
		return errLiveLab
	}
	if g.commissioned != nil {
		if pin.ACPOwner == nil || *pin.ACPOwner != intent.ACPDevice || (g.renewal == nil && intent.Generation != 1) {
			return errLiveLab
		}
	} else if intent.ACPDevice != ([32]byte{}) {
		return errLiveLab
	}
	g.withdrawalPending = &intent
	return nil
}

// Abandon a prepared but failed application without creating an acknowledgement.
func (g *liveLabGate) abandonWithdrawal(intent withdrawalLabIntent) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.withdrawalPending != nil && *g.withdrawalPending == intent {
		g.withdrawalPending = nil
	}
}

// The gate signs its actual applied snapshot only after the exact current
// pin is withdrawn. Context cancellation is an applied decision, not proof
// that a remote peer has already observed a reset. The caller and the live
// acceptance test separately check the renewable lease and remote streams.
func (g *liveLabGate) signAppliedWithdrawal(intent withdrawalLabIntent) (withdrawalLabReceipt, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.withdrawalPending == nil || *g.withdrawalPending != intent {
		return withdrawalLabReceipt{}, errLiveLab
	}
	// Even an unsuccessful signing attempt may not be revived by replay.
	g.withdrawalPending = nil
	if !validWithdrawalLabIntent(intent) || intent.Installation != g.installation ||
		len(g.withdrawalSigner) != ed25519.PrivateKeySize || g.revision != intent.Revision+1 ||
		!g.retired[intent.Digest] || len(g.active[intent.Digest]) != 0 {
		return withdrawalLabReceipt{}, errLiveLab
	}
	if _, ok := g.pins[intent.Device]; ok {
		return withdrawalLabReceipt{}, errLiveLab
	}
	for _, pin := range g.pins {
		if pin.Digest == intent.Digest || (pin.ACPOwner != nil && *pin.ACPOwner == intent.ACPDevice) {
			return withdrawalLabReceipt{}, errLiveLab
		}
	}
	rev, checksum, err := readLiveLabFloorBounded(g.floor, splitMultiMaxRevisions)
	if err != nil || rev != g.revision || checksum != g.checksum || checksum == ([32]byte{}) {
		return withdrawalLabReceipt{}, errLiveLab
	}
	if !g.coldReceiptReadyLocked(nil) {
		return withdrawalLabReceipt{}, errLiveLab
	}
	body := withdrawalLabReceiptBody{Intent: intent, Revision: rev, Snapshot: checksum}
	message, err := renewalLabSigningBytes(withdrawalLabReceiptDomain, body)
	if err != nil {
		return withdrawalLabReceipt{}, err
	}
	return withdrawalLabReceipt{Body: body, Signature: [64]byte(ed25519.Sign(g.withdrawalSigner, message))}, nil
}

func verifyWithdrawalLabReceipt(receipt withdrawalLabReceipt, expected withdrawalLabIntent, gateway ed25519.PublicKey) error {
	if len(gateway) != ed25519.PublicKeySize || !validWithdrawalLabIntent(expected) ||
		receipt.Body.Intent != expected || receipt.Body.Revision != expected.Revision+1 ||
		receipt.Body.Snapshot == ([32]byte{}) {
		return errLiveLab
	}
	message, err := renewalLabSigningBytes(withdrawalLabReceiptDomain, receipt.Body)
	if err != nil || !ed25519.Verify(gateway, message, receipt.Signature[:]) {
		return errLiveLab
	}
	return nil
}

// No receipt is produced for a stale generation or unknown device. All
// validation, selective apply, lease cancellation and receipt signing are
// serialized under the existing bounded authority mutation lock; data
// forwarding does not acquire an additional receipt lock.
func (a *splitMultiAuthority) revokeWithReceipt(now time.Time, label string, intent withdrawalLabIntent) (withdrawalLabReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.renewal == nil || !a.renewalClockLocked(now) || !a.expireLocked(now) {
		return withdrawalLabReceipt{}, errLiveLab
	}
	lease := a.renewal.leases[label]
	if lease == nil || lease.device != intent.Device || lease.current != intent.Digest ||
		lease.generation != intent.Generation || !a.leaseLiveLocked(now, label, lease) ||
		a.gate.checkWithdrawal(intent) != nil {
		return withdrawalLabReceipt{}, errLiveLab
	}
	defer a.gate.abandonWithdrawal(intent)
	revision, err := a.revokeLocked(now, label)
	if err != nil || revision != intent.Revision+1 || lease.ctx.Err() == nil ||
		a.renewal.leases[label] != nil || a.grants[label] != nil {
		return withdrawalLabReceipt{}, errLiveLab
	}
	return a.gate.signAppliedWithdrawal(intent)
}

// Explicit lab-only provisioned signer. Do not silently generate a replacement
// for a missing or mismatched protected role. Copy the key into the gate's
// owned memory while the caller clears its temporary copy.
func (g *liveLabGate) enablePinnedWithdrawalReceipts(key ed25519.PrivateKey, pin [32]byte) (ed25519.PublicKey, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.capacity == 0 || g.commissioned == nil || len(g.withdrawalSigner) != 0 ||
		pin == ([32]byte{}) || len(key) != ed25519.PrivateKeySize ||
		!bytes.Equal(key.Public().(ed25519.PublicKey), pin[:]) {
		return nil, errLiveLab
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	defer clear(derived)
	if !bytes.Equal(derived, key) {
		return nil, errLiveLab
	}
	g.withdrawalSigner = append(ed25519.PrivateKey(nil), key...)
	return append(ed25519.PublicKey(nil), pin[:]...), nil
}
