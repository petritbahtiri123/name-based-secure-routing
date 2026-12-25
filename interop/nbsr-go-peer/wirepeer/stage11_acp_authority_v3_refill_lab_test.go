//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAuthorityV3RefillWindow(t *testing.T) {
	ch := [16]byte{1}
	w := newAuthorityRefillWindow(ch)
	next := uint64(8)
	consume := func(epoch, slot uint64) (uint64, bool) {
		id := next
		next += 4
		pre, e := streamcredit.EncodePreface(ch, 1, epoch, slot, id)
		if e != nil {
			t.Fatal(e)
		}
		return id, w.consume(id, pre)
	}
	if w.refill(ch, 2) {
		t.Fatal("refill before low watermark")
	}
	for slot := uint64(1); slot < 48; slot++ {
		id, ok := consume(1, slot)
		if !ok || !w.release(id) {
			t.Fatal("initial consumption", slot)
		}
	}
	if w.refill([16]byte{9}, 2) || w.refill(ch, 3) || !w.refill(ch, 2) {
		t.Fatal("refill exact channel/epoch")
	}
	if w.refill(ch, 2) || w.refill(ch, 3) {
		t.Fatal("third epoch before retirement")
	}
	// Old unused, draining credit can still be accepted, and counts toward the same active bound.
	old, ok := consume(1, 48)
	if !ok {
		t.Fatal("draining unused credit")
	}
	var other []uint64
	for slot := uint64(0); slot < 62; slot++ {
		id, ok := consume(2, slot)
		if !ok {
			t.Fatal("new credit", slot)
		}
		other = append(other, id)
	}
	if _, ok = consume(2, 62); ok {
		t.Fatal("more than64 active")
	}
	if w.refill(ch, 3) {
		t.Fatal("refill at capacity")
	}
	if !w.release(old) || !w.release(4) || w.release(old) {
		t.Fatal("release once")
	}
	if _, ok = consume(1, 49); ok {
		t.Fatal("retired epoch")
	}
	if !w.refill(ch, 3) {
		t.Fatal("retired epoch permits next refill")
	}
	if w.refill(ch, 4) {
		t.Fatal("third overlap")
	}
	prior := other[0]
	pre, _ := streamcredit.EncodePreface(ch, 1, 3, 0, prior)
	if w.consume(prior, pre) {
		t.Fatal("stream id replay across epochs")
	}
	if _, ok = consume(3, 0); !ok {
		t.Fatal("new epoch credit")
	}
	for _, id := range other {
		if !w.release(id) {
			t.Fatal("release activated assignment")
		}
	}
	if _, ok = consume(2, 63); ok {
		t.Fatal("draining retired")
	}
}
func TestAuthorityV3RefillConcurrent(t *testing.T) {
	ch := [16]byte{4}
	w := newAuthorityRefillWindow(ch)
	var wg sync.WaitGroup
	var count atomic.Int32
	start := make(chan struct{})
	for slot := uint64(1); slot < 64; slot++ {
		for attempt := uint64(0); attempt < 2; attempt++ {
			id := 8 + 4*(slot*2+attempt)
			pre, _ := streamcredit.EncodePreface(ch, 1, 1, slot, id)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if w.consume(id, pre) {
					count.Add(1)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	if count.Load() != 63 || w.refill(ch, 2) {
		t.Fatal("concurrent exact bound", count.Load())
	}
}
func TestAuthorityV3RefillWire(t *testing.T) {
	b, _ := hex.DecodeString("1e4e5343520101404142434445464748494a4b4c4d4e4f0000000000000002")
	ch, ep, ok := decodeAuthorityRefill(b, 1)
	if !ok || ep != 2 {
		t.Fatal("frozen request")
	}
	want := bytes.Clone(b)
	want[6] = 2
	got := encodeAuthorityRefill(ch, ep, 2)
	if !bytes.Equal(got[:], want) {
		t.Fatal("frozen grant")
	}
	if _, _, ok = decodeAuthorityRefill(want, 1); ok {
		t.Fatal("wrong kind")
	}
	b[0] = 29
	if _, _, ok = decodeAuthorityRefill(b, 1); ok {
		t.Fatal("wrong length")
	}
}

func TestAuthorityV3RefillProfileAndLifetimeBound(t *testing.T) {
	p := compactV3TestProfile()
	p.Version = authorityV3Stream64ProfileName
	p.OwnerCount = 2
	p.WideOwners[0] = p.Owners[0]
	p.WideOwners[1] = p.Owners[1]
	p.Owners = [4][32]byte{}
	raw, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	old := sha256.Sum256(append([]byte("NBSR isolated actual authority stream64 profile v3\x00"), raw...))
	pin, e := authorityV3ProfilePin(p)
	if e != nil || pin != old || authorityV3RefillEnabled(p) {
		t.Fatal("old signed stream64 profile", e)
	}
	q := p
	q.Version = authorityV3RefillProfileName
	pin, e = authorityV3ProfilePin(q)
	if e != nil || pin == old || !authorityV3RefillEnabled(q) || authorityV3Stream64Enabled(q) {
		t.Fatal("refill pin", e)
	}
	if _, e = compactV3ProfileID(q); e == nil {
		t.Fatal("old sidecar enabled refill")
	}
	q.WideOwners[2] = [32]byte{99}
	if authorityV3RefillEnabled(q) {
		t.Fatal("wrong profile tail")
	}
	ch := [16]byte{8}
	w := newAuthorityRefillWindow(ch)
	if !w.release(4) {
		t.Fatal("initial settlement")
	}
	id := uint64(8)
	for epoch := uint64(1); epoch <= authorityRefillMaxEpoch; epoch++ {
		first := uint64(0)
		if epoch == 1 {
			first = 1
		}
		for slot := first; slot < 64; slot++ {
			pre, e := streamcredit.EncodePreface(ch, 1, epoch, slot, id)
			if e != nil || !w.consume(id, pre) || !w.release(id) {
				t.Fatalf("epoch%d slot%d", epoch, slot)
			}
			id += 4
		}
		if epoch < authorityRefillMaxEpoch && !w.refill(ch, epoch+1) {
			t.Fatalf("refill %d", epoch)
		}
	}
	if len(w.seen) != authorityRefillReplayLimit || w.refill(ch, authorityRefillMaxEpoch+1) {
		t.Fatal("lifetime bound", len(w.seen))
	}
	t.Logf("exact bounded lifetime replay=%d; epoch=%d; active=0", len(w.seen), w.current.number)
}
