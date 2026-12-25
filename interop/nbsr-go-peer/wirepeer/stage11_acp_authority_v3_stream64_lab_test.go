//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAuthorityV3Stream64ProfileIsolation(t *testing.T) {
	p := compactV3TestProfile()
	p.Version = authorityV3WideProfileName
	p.OwnerCount = 32
	p.Owners = [4][32]byte{}
	for i := range p.WideOwners {
		p.WideOwners[i] = [32]byte{byte(i + 1)}
	}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	old := sha256.Sum256(append([]byte("NBSR isolated actual authority wide32 profile v3\x00"), raw...))
	pin, e := authorityV3ProfilePin(p)
	if e != nil || pin != old {
		t.Fatal("wide pin changed", e)
	}
	w := p
	w.Version = authorityV3Stream64ProfileName
	pin, e = authorityV3ProfilePin(w)
	if e != nil || pin == old {
		t.Fatal("new profile pin", e)
	}
	encoded, e := json.Marshal(w)
	if e != nil {
		t.Fatal(e)
	}
	var got compactRetentionProfileV3
	if json.Unmarshal(encoded, &got) != nil || got != w {
		t.Fatal("canonical profile roundtrip")
	}
	if _, e = compactV3ProfileID(w); e == nil {
		t.Fatal("legacy sidecar accepted stream64")
	}
	if authorityV3Stream64Enabled(p) || !authorityV3Stream64Enabled(w) {
		t.Fatal("profile gating")
	}
	w.OwnerCount = 2
	for i := 2; i < 32; i++ {
		w.WideOwners[i] = [32]byte{}
	}
	if !authorityV3Stream64Enabled(w) {
		t.Fatal("two-owner profile")
	}
	bad := w
	bad.WideOwners[3] = [32]byte{9}
	if authorityV3Stream64Enabled(bad) {
		t.Fatal("invalid tail profile enabled")
	}
	bad = w
	bad.OwnerCount = 33
	if authorityV3Stream64Enabled(bad) {
		t.Fatal("capacity overflow")
	}
	if bytes.Equal(encoded, raw) {
		t.Fatal("same wire profile")
	}
}

func TestAuthorityV3Stream64CreditBounds(t *testing.T) {
	ch := [16]byte{4}
	wide := renewalLabCreditSlots{wide: true}
	wide.used[0] = true
	legacy := renewalLabCreditSlots{}
	legacy.used[0] = true
	makePref := func(c [16]byte, epoch, slot, id uint64) []byte {
		b, e := streamcredit.EncodePreface(c, 1, epoch, slot, id)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	id := uint64(8)
	wrong := ch
	wrong[0] ^= 1
	for _, b := range [][]byte{makePref(wrong, 1, 1, id), makePref(ch, 2, 1, id), makePref(ch, 1, 1, id+4), makePref(ch, 1, 0, id)} {
		if wide.admit(ch, id, b) {
			t.Fatal("wrong credit accepted")
		}
	}
	for i := uint64(1); i < 64; i++ {
		b := makePref(ch, 1, i, id)
		if !wide.admit(ch, id, b) {
			t.Fatal("wide rejected", i)
		}
		if legacy.admit(ch, id, b) != (i < 48) {
			t.Fatal("legacy bound changed", i)
		}
		if wide.admit(ch, id+4, makePref(ch, 1, i, id+4)) {
			t.Fatal("spent slot reused", i)
		}
		id += 8
	}
	if _, e := streamcredit.EncodePreface(ch, 1, 1, 64, id); e == nil {
		t.Fatal("invalid wire slot")
	}
}

func TestAuthorityV3Stream64ConcurrentCredit(t *testing.T) {
	ch := [16]byte{7}
	slots := renewalLabCreditSlots{wide: true}
	slots.used[0] = true
	var accepted atomic.Int32
	var workers sync.WaitGroup
	start := make(chan struct{})
	// Two different stream IDs compete for each nonzero slot. Exactly one
	// admission per slot, even with simultaneous attempts, independent of order.
	for slot := uint64(1); slot < 64; slot++ {
		for attempt := uint64(0); attempt < 2; attempt++ {
			id := 8 + 4*(2*slot+attempt)
			pre, e := streamcredit.EncodePreface(ch, 1, 1, slot, id)
			if e != nil {
				t.Fatal(e)
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				<-start
				if slots.admit(ch, id, pre) {
					accepted.Add(1)
				}
			}()
		}
	}
	close(start)
	workers.Wait()
	if accepted.Load() != 63 {
		t.Fatalf("accepted %d, want63", accepted.Load())
	}
	for i, used := range slots.used {
		if !used {
			t.Fatalf("unspent slot %d", i)
		}
	}
}
