//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync"
	"testing"
	"time"
)

func splitMultiRequest(t *testing.T, installation [16]byte, now time.Time, code string) splitPairWire {
	t.Helper()
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	c, err := makeLiveClient(t.TempDir(), "device", tls.Certificate{Certificate: server.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := newLiveLabPairing(now, installation, c)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic distinct codes prevent a random collision from masking the cross-device control.
	p.codeHash = sha256.Sum256([]byte(code))
	p.signature = ed25519.Sign(c.proof, liveEnrollmentBytes(installation, p))
	return splitPairWire{p.leaf, p.proof, p.challenge, p.codeHash, p.signature, p.created, p.expires}
}

func TestSplitMultiDeviceRegistryIndependentPairing(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	registry, err := newSplitDeviceRegistry(installation, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	b := splitMultiRequest(t, installation, now, "12345678")
	c := splitMultiRequest(t, installation, now, "87654321")
	lb, err := registry.submit(now, b)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := registry.submit(now, c)
	if err != nil {
		t.Fatal(err)
	}
	if lb == lc || len(registry.pending(now)) != 2 {
		t.Fatal("independent pending clients not visible")
	}
	if registry.status(now, lb).Fingerprint == registry.status(now, lc).Fingerprint {
		t.Fatal("identities not independent")
	}
	if registry.approve(now, lb, "87654321", sha256.Sum256(b.Leaf)) == nil {
		t.Fatal("cross-client pairing code accepted")
	}
	if err := registry.approve(now, lb, "12345678", sha256.Sum256(b.Leaf)); err != nil {
		t.Fatal(err)
	}
	if registry.status(now, lc).State != "pending" || registry.status(now, lb).State != "enrolled" {
		t.Fatal("approval leaked across clients or granted access")
	}
	if registry.approve(now, lb, "12345678", sha256.Sum256(b.Leaf)) == nil {
		t.Fatal("duplicate approval accepted")
	}
	if err := registry.approve(now, lc, "87654321", sha256.Sum256(c.Leaf)); err != nil {
		t.Fatal(err)
	}
	if len(registry.pending(now)) != 0 || registry.status(now, lc).State != "enrolled" {
		t.Fatal("approval did not stay separate from grants")
	}
}

func TestSplitMultiDeviceRegistryCapacityExpiryReplay(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	if _, err := newSplitDeviceRegistry(installation, 33, 2); err == nil {
		t.Fatal("unbounded capacity")
	}
	if _, err := newSplitDeviceRegistry(installation, 2, 3); err == nil {
		t.Fatal("pending exceeds device bound")
	}
	registry, err := newSplitDeviceRegistry(installation, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	b := splitMultiRequest(t, installation, now, "11111111")
	c := splitMultiRequest(t, installation, now, "22222222")
	d := splitMultiRequest(t, installation, now, "33333333")
	lb, err := registry.submit(now, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.submit(now, b); err == nil {
		t.Fatal("replay accepted")
	}
	if _, err := registry.submit(now, c); err != nil {
		t.Fatal(err)
	}
	if _, err := registry.submit(now, d); err == nil {
		t.Fatal("pending bound not enforced")
	}
	if err := registry.approve(now.Add(30*time.Second), lb, "11111111", sha256.Sum256(b.Leaf)); err == nil {
		t.Fatal("expired approval accepted")
	}
	if registry.status(now.Add(30*time.Second), lb).State != "expired" || len(registry.pending(now.Add(30*time.Second))) != 0 {
		t.Fatal("expired pending not cleaned")
	}
	e := splitMultiRequest(t, installation, now.Add(30*time.Second), "44444444")
	if _, err := registry.submit(now.Add(30*time.Second), e); err != nil {
		t.Fatal(err)
	}
	f := splitMultiRequest(t, installation, now.Add(30*time.Second), "55555555")
	if _, err := registry.submit(now.Add(30*time.Second), f); err == nil {
		t.Fatal("installation device bound not enforced")
	}
}

func TestSplitMultiDeviceRegistryConcurrentSubmissions(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	registry, err := newSplitDeviceRegistry(installation, 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	requests := make([]splitPairWire, 4)
	for i := range requests {
		requests[i] = splitMultiRequest(t, installation, now, fmt.Sprintf("%08d", i+1))
	}
	start := make(chan struct{})
	labels := make(chan string, len(requests))
	var wg sync.WaitGroup
	for _, request := range requests {
		wg.Add(1)
		go func(q splitPairWire) {
			defer wg.Done()
			<-start
			if label, err := registry.submit(now, q); err == nil {
				labels <- label
			}
		}(request)
	}
	close(start)
	wg.Wait()
	close(labels)
	accepted := map[string]bool{}
	for label := range labels {
		if accepted[label] {
			t.Fatal("duplicate label")
		}
		accepted[label] = true
	}
	if len(accepted) != 2 || len(registry.pending(now)) != 2 {
		t.Fatal("concurrent pending capacity not enforced")
	}
}
