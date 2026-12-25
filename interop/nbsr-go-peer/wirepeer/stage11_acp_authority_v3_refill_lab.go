//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"encoding/binary"
	"math/bits"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
	"sync"
)

// Explicit bounded profile. Two current/draining bitmaps and exact lifetime
// stream identity replay inventory. No authority is represented by this window;
// the live gate must authorize both admission and control refill.
const authorityRefillMaxEpoch = 256
const authorityRefillReplayLimit = authorityRefillMaxEpoch * 64

type authorityCreditEpoch struct {
	number   uint64
	used     uint64
	assigned int
}
type authorityRefillWindow struct {
	mu                sync.Mutex
	channel           [16]byte
	current, draining authorityCreditEpoch
	// Map values are active epoch (nonzero) or retired stream (zero).
	seen map[uint64]uint64
}

func newAuthorityRefillWindow(channel [16]byte) *authorityRefillWindow {
	return &authorityRefillWindow{channel: channel, current: authorityCreditEpoch{number: 1, used: 1, assigned: 1}, seen: map[uint64]uint64{4: 1}}
}
func (w *authorityRefillWindow) consume(id uint64, wire []byte) bool {
	if id < 8 || id%4 != 0 || len(wire) == 0 || len(wire) > 64 {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.channel == ([16]byte{}) || w.current.assigned+w.draining.assigned >= 64 || len(w.seen) >= authorityRefillReplayLimit {
		return false
	}
	if _, exists := w.seen[id]; exists {
		return false
	}
	for _, epoch := range []*authorityCreditEpoch{&w.current, &w.draining} {
		if epoch.number == 0 {
			continue
		}
		for slot := uint64(0); slot < 64; slot++ {
			if epoch.used&(uint64(1)<<slot) != 0 {
				continue
			}
			want, e := streamcredit.EncodePreface(w.channel, 1, epoch.number, slot, id)
			if e != nil || !bytes.Equal(wire, want) {
				continue
			}
			epoch.used |= uint64(1) << slot
			epoch.assigned++
			w.seen[id] = epoch.number
			return true
		}
	}
	return false
}
func (w *authorityRefillWindow) release(id uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	epoch := w.seen[id]
	if epoch == 0 {
		return false
	}
	var e *authorityCreditEpoch
	if epoch == w.current.number {
		e = &w.current
	} else if epoch == w.draining.number {
		e = &w.draining
	} else {
		return false
	}
	if e.assigned <= 0 {
		return false
	}
	e.assigned--
	w.seen[id] = 0
	if w.draining.number != 0 && w.draining.assigned == 0 {
		w.draining = authorityCreditEpoch{}
	}
	return true
}

// The bound peer already authenticated the exact channel. A single control
// reader calls refill; no pending network operation occurs under this mutex.
// Like the Rust reference, allow refill only at low watermark <=16 remaining,
// never more than two epochs, retire the old epoch only after assignments drain.
func (w *authorityRefillWindow) refill(channel [16]byte, epoch uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if channel != w.channel || channel == ([16]byte{}) || w.draining.number != 0 || w.current.number >= authorityRefillMaxEpoch || epoch != w.current.number+1 || bits.OnesCount64(w.current.used) < 48 || w.current.assigned >= 64 || len(w.seen) >= authorityRefillReplayLimit {
		return false
	}
	old := w.current
	w.current = authorityCreditEpoch{number: epoch}
	if old.assigned > 0 {
		w.draining = old
	}
	return true
}

// Frozen NSCR frame: one-byte length30, NSCR magic, version1, kind1/2,
// channel16 and big-endian epoch8. Exact P2D transport vector, no new wire.
func decodeAuthorityRefill(raw []byte, kind byte) ([16]byte, uint64, bool) {
	var ch [16]byte
	if len(raw) != 31 || raw[0] != 30 || string(raw[1:5]) != "NSCR" || raw[5] != 1 || raw[6] != kind || (kind != 1 && kind != 2) {
		return ch, 0, false
	}
	copy(ch[:], raw[7:23])
	epoch := binary.BigEndian.Uint64(raw[23:31])
	return ch, epoch, epoch != 0 && ch != ([16]byte{})
}
func encodeAuthorityRefill(ch [16]byte, epoch uint64, kind byte) [31]byte {
	var raw [31]byte
	raw[0] = 30
	copy(raw[1:5], "NSCR")
	raw[5] = 1
	raw[6] = kind
	copy(raw[7:23], ch[:])
	binary.BigEndian.PutUint64(raw[23:31], epoch)
	return raw
}
