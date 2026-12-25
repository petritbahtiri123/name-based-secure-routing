//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

func splitPickup(label string) [32]byte { return sha256.Sum256([]byte("synthetic-pickup-" + label)) }

func TestSplitMultiAuthorityIndependentGrantPickup(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	authority, err := newSplitMultiAuthority(now, installation, 4, 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	b := splitMultiRequest(t, installation, now, "12345678")
	c := splitMultiRequest(t, installation, now, "87654321")
	lb, err := authority.submit(now, b, splitPickup("B"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.submit(now, c, splitPickup("B")); err == nil {
		t.Fatal("cross-device capability reused")
	}
	lc, err := authority.submit(now, c, splitPickup("C"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.grant(now, lb, serviceName); err == nil {
		t.Fatal("grant before independent approval")
	}
	if err := authority.approve(now, lb, "12345678", sha256.Sum256(b.Leaf)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := authority.gate.authorize(t.Context(), b.Leaf); ok {
		t.Fatal("approval automatically granted access")
	}
	if _, err := authority.grant(now, lb, "wrong.example"); err == nil {
		t.Fatal("incorrect service accepted")
	}
	if _, err := authority.grant(now, lb, serviceName); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.take(now, lc, splitPickup("B")); err == nil {
		t.Fatal("cross-client pickup")
	}
	if _, err := authority.take(now, lb, splitPickup("C")); err == nil {
		t.Fatal("wrong owner capability")
	}
	if _, _, _, ok := authority.gate.authorize(t.Context(), c.Leaf); ok {
		t.Fatal("sibling automatically granted")
	}
	first, err := authority.take(now, lb, splitPickup("B"))
	if err != nil || first.Op != "grant" || len(first.Grant) == 0 {
		t.Fatal("owner grant pickup failed", err)
	}
	if _, err := authority.take(now, lb, splitPickup("B")); err == nil {
		t.Fatal("grant pickup replay accepted")
	}
	if err := authority.approve(now, lc, "87654321", sha256.Sum256(c.Leaf)); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.grant(now, lc, serviceName); err != nil {
		t.Fatal(err)
	}
	second, err := authority.take(now, lc, splitPickup("C"))
	if err != nil || sha256.Sum256(first.Grant) == sha256.Sum256(second.Grant) {
		t.Fatal("distinct grant issuance failed", err)
	}
	if authority.status(now, lb).State != "granted" || authority.status(now, lc).State != "granted" {
		t.Fatal("independent granted states missing")
	}
}

func TestSplitMultiAuthorityRevocationSymmetric(t *testing.T) {
	for _, target := range []int{0, 1} {
		t.Run([]string{"first", "second"}[target], func(t *testing.T) {
			now := time.Now()
			installation := randomFixtureID()
			authority, err := newSplitMultiAuthority(now, installation, 4, 2, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			requests := []splitPairWire{splitMultiRequest(t, installation, now, "11111111"), splitMultiRequest(t, installation, now, "22222222")}
			labels := make([]string, 2)
			grants := make([]splitPairMsg, 2)
			for i, q := range requests {
				labels[i], err = authority.submit(now, q, splitPickup([]string{"first", "second"}[i]))
				if err != nil {
					t.Fatal(err)
				}
				if err = authority.approve(now, labels[i], []string{"11111111", "22222222"}[i], sha256.Sum256(q.Leaf)); err != nil {
					t.Fatal(err)
				}
				if _, err = authority.grant(now, labels[i], serviceName); err != nil {
					t.Fatal(err)
				}
				grants[i], err = authority.take(now, labels[i], splitPickup([]string{"first", "second"}[i]))
				if err != nil {
					t.Fatal(err)
				}
			}
			_, activeTarget, releaseTarget, ok := authority.gate.authorize(t.Context(), requests[target].Leaf)
			if !ok {
				t.Fatal("target denied before revoke")
			}
			defer releaseTarget()
			sibling := 1 - target
			_, activeSibling, releaseSibling, ok := authority.gate.authorize(t.Context(), requests[sibling].Leaf)
			if !ok {
				t.Fatal("sibling denied before revoke")
			}
			defer releaseSibling()
			if _, err := authority.revoke(now, "unknown"); err == nil {
				t.Fatal("unknown revoke accepted")
			}
			revision, err := authority.revoke(now, labels[target])
			if err != nil || revision != 4 {
				t.Fatal("revoke failed", err)
			}
			if activeTarget.Err() == nil || activeSibling.Err() != nil || authority.gate.permits(sha256.Sum256(grants[target].Grant)) || !authority.gate.permits(sha256.Sum256(grants[sibling].Grant)) {
				t.Fatal("target revoke affected sibling or did not take effect")
			}
			if _, err := authority.revoke(now, labels[target]); err == nil {
				t.Fatal("repeated revoke accepted")
			}
			if _, err := authority.grant(now, labels[target], serviceName); err == nil {
				t.Fatal("revoked identity re-granted")
			}
			if _, err := authority.take(now, labels[target], splitPickup([]string{"first", "second"}[target])); err == nil {
				t.Fatal("revoked grant pickup accepted")
			}
			if authority.status(now, labels[target]).State != "revoked" || authority.status(now, labels[sibling]).State != "granted" {
				t.Fatal("incorrect per-device status")
			}
		})
	}
}

func TestSplitMultiThirtyClientsStableHandlesAndIsolatedRevocation(t *testing.T) {
	now := time.Now()
	installation := randomFixtureID()
	a, err := newSplitMultiAuthority(now, installation, 32, 32, t.TempDir())
	if err != nil {
		t.Fatal("bounded 32-device lab required", err)
	}
	const count = 30
	requests := make([]splitPairWire, count)
	labels := make([]string, count)
	for i := 0; i < count; i++ {
		code := fmt.Sprintf("%08d", 1000+i)
		requests[i] = splitMultiRequest(t, installation, now, code)
		labels[i], err = a.submit(now, requests[i], splitPickup(code))
		if err != nil {
			t.Fatal(i, err)
		}
	}
	if labels[24] != "D025" || labels[25] != "D026" || labels[29] != "D030" {
		t.Fatalf("unsafe handles at 25/26/30: %q %q %q", labels[24], labels[25], labels[29])
	}
	if len(a.list(now, true)) != count {
		t.Fatal("pending identities missing")
	}
	active := make([]context.Context, count)
	for i, q := range requests {
		code := fmt.Sprintf("%08d", 1000+i)
		fp := sha256.Sum256(q.Leaf)
		if i == 24 || i == 25 || i == 29 {
			wrong := sha256.Sum256(requests[(i+1)%count].Leaf)
			if err = a.approve(now, labels[i], code, wrong); err == nil {
				t.Fatal("cross-request approval accepted", i)
			}
			if a.status(now, labels[i]).State != "pending" {
				t.Fatal("pending changed", i)
			}
		}
		if err = a.approve(now, labels[i], code, fp); err != nil {
			t.Fatal(i, err)
		}
		if _, _, _, ok := a.gate.authorize(t.Context(), q.Leaf); ok {
			t.Fatal("approval granted access", i)
		}
		if _, err = a.grant(now, labels[i], serviceName); err != nil {
			t.Fatal(i, err)
		}
		_, ctx, release, ok := a.gate.authorize(t.Context(), q.Leaf)
		if !ok {
			t.Fatal("authorized device denied", i)
		}
		active[i] = ctx
		defer release()
	}
	for _, target := range []int{24, 25, 29} {
		if _, err = a.revoke(now, labels[target]); err != nil {
			t.Fatal(err)
		}
		if active[target].Err() == nil {
			t.Fatal("target active use not cancelled")
		}
		if _, _, _, ok := a.gate.authorize(t.Context(), requests[target].Leaf); ok {
			t.Fatal("revoked new use accepted")
		}
	}
	for i, q := range requests {
		if i == 24 || i == 25 || i == 29 {
			continue
		}
		if active[i].Err() != nil {
			t.Fatal("unaffected original context cancelled", i)
		}
		if _, _, release, ok := a.gate.authorize(t.Context(), q.Leaf); !ok {
			t.Fatal("unaffected new use denied", i)
		} else {
			release()
		}
	}
	for i := 30; i < 32; i++ {
		q := splitMultiRequest(t, installation, now, fmt.Sprintf("%08d", 1000+i))
		if _, err = a.submit(now, q, splitPickup(fmt.Sprint(i))); err != nil {
			t.Fatal("remaining capacity denied", err)
		}
	}
	overflow := splitMultiRequest(t, installation, now, "00009999")
	if _, err = a.submit(now, overflow, splitPickup("overflow")); err == nil {
		t.Fatal("capacity overflow admitted")
	}
}
