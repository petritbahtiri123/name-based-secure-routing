//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func splitMultiGate(t *testing.T, capacity int) (*liveLabGate, func(liveSnapshot) []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gate := &liveLabGate{installation: randomFixtureID(), operator: pub, floor: ownedWirepeerTestDir(t), capacity: capacity}
	return gate, func(s liveSnapshot) []byte {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return ed25519.Sign(key, append([]byte(liveLabTag), raw...))
	}
}

func splitMultiBinding(t *testing.T, expires int64) liveBinding {
	t.Helper()
	leaf, err := fixtureLeaf(clientName, x509.ExtKeyUsageClientAuth)
	if err != nil {
		t.Fatal(err)
	}
	proof, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return liveBinding{Leaf: leaf.Certificate[0], Proof: [32]byte(proof), Digest: sha256.Sum256(leaf.Certificate[0]), Expires: expires}
}

func TestSplitMultiGatewaySelectiveCancellationAndReplay(t *testing.T) {
	gate, sign := splitMultiGate(t, 4)
	expiry := time.Now().Add(40 * time.Second).Unix()
	b, c, d := splitMultiBinding(t, expiry), splitMultiBinding(t, expiry), splitMultiBinding(t, expiry)
	snapshot := liveSnapshot{Installation: gate.installation, Service: serviceName, Revision: 1, Expires: expiry, Routes: []liveBinding{b, c, d}}
	if err := gate.apply(snapshot, sign(snapshot)); err != nil {
		t.Fatal(err)
	}
	_, beforeB, releaseB, ok := gate.authorize(t.Context(), b.Leaf)
	if !ok {
		t.Fatal("B denied")
	}
	defer releaseB()
	_, beforeC, releaseC, ok := gate.authorize(t.Context(), c.Leaf)
	if !ok {
		t.Fatal("C denied")
	}
	defer releaseC()
	old := snapshot
	snapshot.Revision++
	snapshot.Routes = []liveBinding{b, d}
	if err := gate.apply(snapshot, sign(snapshot)); err != nil {
		t.Fatal(err)
	}
	if beforeC.Err() == nil || beforeB.Err() != nil || !gate.permits(b.Digest) || !gate.permits(d.Digest) || gate.permits(c.Digest) {
		t.Fatal("selective cancellation failed")
	}
	if _, _, _, ok := gate.authorize(t.Context(), c.Leaf); ok {
		t.Fatal("revoked device admitted")
	}
	if gate.apply(old, sign(old)) == nil {
		t.Fatal("stale policy accepted")
	}
	snapshot.Revision++
	snapshot.Routes = []liveBinding{b, c, d}
	if gate.apply(snapshot, sign(snapshot)) == nil {
		t.Fatal("retired grant replayed in higher policy")
	}
	releaseB()
	releaseC()
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if len(gate.active) != 0 {
		t.Fatal("released active ownership retained")
	}
}

func TestSplitMultiGatewayPerGrantExpiry(t *testing.T) {
	gate, sign := splitMultiGate(t, 4)
	expiry := time.Now().Add(30 * time.Second).Unix()
	b, c := splitMultiBinding(t, expiry), splitMultiBinding(t, time.Now().Add(2*time.Second).Unix())
	snapshot := liveSnapshot{Installation: gate.installation, Service: serviceName, Revision: 1, Expires: expiry, Routes: []liveBinding{b, c}}
	if err := gate.apply(snapshot, sign(snapshot)); err != nil {
		t.Fatal(err)
	}
	_, beforeB, releaseB, ok := gate.authorize(t.Context(), b.Leaf)
	if !ok {
		t.Fatal("B denied")
	}
	defer releaseB()
	_, beforeC, releaseC, ok := gate.authorize(t.Context(), c.Leaf)
	if !ok {
		t.Fatal("C denied")
	}
	defer releaseC()
	select {
	case <-beforeC.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("expired C still active")
	}
	if beforeB.Err() != nil || !gate.permits(b.Digest) || gate.permits(c.Digest) {
		t.Fatal("expiry propagated to sibling or admitted expired target")
	}
	if _, _, _, ok := gate.authorize(t.Context(), c.Leaf); ok {
		t.Fatal("expired device admitted")
	}
}

func TestSplitMultiGatewayBoundsAndConcurrentAdmission(t *testing.T) {
	gate, sign := splitMultiGate(t, 2)
	expiry := time.Now().Add(40 * time.Second).Unix()
	b, c, d := splitMultiBinding(t, expiry), splitMultiBinding(t, expiry), splitMultiBinding(t, expiry)
	snapshot := liveSnapshot{Installation: gate.installation, Service: serviceName, Revision: 1, Expires: expiry, Routes: []liveBinding{b, c, d}}
	if gate.apply(snapshot, sign(snapshot)) == nil {
		t.Fatal("capacity exceeded")
	}
	alias := c
	alias.Proof = b.Proof
	snapshot.Routes = []liveBinding{b, alias}
	if gate.apply(snapshot, sign(snapshot)) == nil {
		t.Fatal("duplicate proof accepted")
	}
	snapshot.Routes = []liveBinding{b, c}
	if err := gate.apply(snapshot, sign(snapshot)); err != nil {
		t.Fatal(err)
	}
	altered := c
	altered.Digest = b.Digest
	snapshot.Revision++
	snapshot.Routes = []liveBinding{altered}
	if gate.apply(snapshot, sign(snapshot)) == nil {
		t.Fatal("grant digest rebound to another leaf")
	}
	// Saturation is bounded per owner and cleanup frees only that owner's slot.
	var releases []func()
	for i := 0; i < 4; i++ {
		_, _, release, ok := gate.authorize(t.Context(), b.Leaf)
		if !ok {
			t.Fatal("expected bounded admission")
		}
		releases = append(releases, release)
	}
	if _, _, _, ok := gate.authorize(t.Context(), b.Leaf); ok {
		t.Fatal("active bound exceeded")
	}
	_, sibling, releaseSibling, ok := gate.authorize(t.Context(), c.Leaf)
	if !ok {
		t.Fatal("sibling blocked by other quota")
	}
	defer releaseSibling()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, release := range releases {
		wg.Add(1)
		go func(done func()) { defer wg.Done(); <-start; done() }(release)
	}
	snapshot.Routes = []liveBinding{c}
	close(start)
	if err := gate.apply(snapshot, sign(snapshot)); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if sibling.Err() != nil || gate.permits(b.Digest) {
		t.Fatal("concurrent cleanup and revoke damaged sibling")
	}
}

// The current lab gate binds channel lifetime to the exact grant digest.
// This negative test proves why a new digest alone is not same-stream renewal.
func TestSplitMultiGatewayGrantReplacementIsNotStreamRenewal(t *testing.T) {
	gate, sign := splitMultiGate(t, 4)
	now := time.Now()
	expiry := now.Add(40 * time.Second).Unix()
	b, c := splitMultiBinding(t, expiry), splitMultiBinding(t, expiry)
	snapshot := liveSnapshot{Installation: gate.installation, Service: serviceName, Revision: 1, Expires: expiry, Routes: []liveBinding{b, c}}
	if err := gate.apply(snapshot, sign(snapshot)); err != nil {
		t.Fatal(err)
	}
	_, activeB, releaseB, ok := gate.authorize(t.Context(), b.Leaf)
	if !ok {
		t.Fatal("B denied")
	}
	defer releaseB()
	_, activeC, releaseC, ok := gate.authorize(t.Context(), c.Leaf)
	if !ok {
		t.Fatal("C denied")
	}
	defer releaseC()
	oldDeadline, ok := activeB.Deadline()
	if !ok {
		t.Fatal("B lacks original grant deadline")
	}
	extension := b
	extension.Expires = now.Add(60 * time.Second).Unix()
	candidate := liveSnapshot{Installation: gate.installation, Service: serviceName, Revision: 2, Expires: extension.Expires, Routes: []liveBinding{extension, c}}
	if gate.apply(candidate, sign(candidate)) == nil {
		t.Fatal("same digest expiry extension accepted")
	}
	if deadline, ok := activeB.Deadline(); !ok || deadline != oldDeadline || activeB.Err() != nil || activeC.Err() != nil || gate.revision != 1 {
		t.Fatal("rejected extension altered existing authority")
	}
	replacement := extension
	replacement.Digest = sha256.Sum256(append([]byte("distinct-synthetic-grant:"), b.Leaf...))
	candidate.Routes = []liveBinding{replacement, c}
	if err := gate.apply(candidate, sign(candidate)); err != nil {
		t.Fatal(err)
	}
	if activeB.Err() == nil || activeC.Err() != nil || gate.permits(b.Digest) || !gate.permits(replacement.Digest) || !gate.permits(c.Digest) {
		t.Fatal("replacement did not retire only the predecessor")
	}
	_, freshB, releaseFreshB, ok := gate.authorize(t.Context(), replacement.Leaf)
	if !ok || freshB.Err() != nil {
		t.Fatal("fresh replacement not admitted")
	}
	defer releaseFreshB()
}
