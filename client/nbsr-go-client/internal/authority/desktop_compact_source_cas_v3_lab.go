//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Lab-only source control journal. This is storage, not authorization:
// callers must verify the actual signed proposal and durable gateway proof.
// Its externally expected pin is never reconstructed from the journal.
type sourceV3CASHead struct {
	Pin, State [32]byte
	Revision   uint64
}
type sourceV3CASRef struct {
	Owner, Record [32]byte
	Candidate     sourceV3CASHead
}
type sourceV3CASBody struct {
	Profile, Previous     [32]byte
	Sequence              uint64
	Accepted              sourceV3CASHead
	Last, Pending         sourceV3CASRef
	LastSlot, PendingSlot uint8
	Slots                 [2][32]byte
}
type sourceV3CASRecord struct {
	Body      sourceV3CASBody
	Signature [64]byte
}
type sourceV3CAS struct {
	dir             string
	profile, source [32]byte
	signer          crypto.Signer
}

const sourceV3CASStateLimit = 8192
const sourceV3CASSeqLimit = 131073

func sourceV3CASHeadValid(h sourceV3CASHead) bool {
	return h.Pin != ([32]byte{}) && h.State != ([32]byte{}) && h.Revision > 0 && h.Revision <= 65536
}
func sourceV3CASRefValid(r sourceV3CASRef) bool {
	return r.Owner != ([32]byte{}) && r.Record != ([32]byte{}) && sourceV3CASHeadValid(r.Candidate)
}
func sourceV3CASMessage(b sourceV3CASBody) []byte {
	raw, _ := json.Marshal(b)
	return append([]byte("NBSR isolated source compact CAS v3\x00"), raw...)
}
func (j sourceV3CAS) valid(b sourceV3CASBody) bool {
	z := [32]byte{}
	if b.Profile != j.profile || b.Profile == z || b.Sequence == 0 || b.Sequence > sourceV3CASSeqLimit || (b.Sequence == 1) != (b.Previous == z) {
		return false
	}
	if b.Accepted == (sourceV3CASHead{}) {
		return b.Sequence == 1 && b.LastSlot == 0 && b.Last == (sourceV3CASRef{}) && b.PendingSlot == 1 && b.Pending.Owner == j.profile &&
			sourceV3CASRefValid(b.Pending) && b.Pending.Candidate.Revision == 1 && b.Slots[0] == b.Pending.Record && b.Slots[1] == z
	}
	if !sourceV3CASHeadValid(b.Accepted) {
		return false
	}
	if b.LastSlot == 0 {
		if b.Last != (sourceV3CASRef{}) {
			return false
		}
	} else if b.LastSlot > 2 || !sourceV3CASRefValid(b.Last) || b.Slots[b.LastSlot-1] != b.Last.Record || b.Last.Candidate != b.Accepted {
		return false
	}
	if b.PendingSlot == 0 {
		return b.Pending == (sourceV3CASRef{})
	}
	return b.PendingSlot <= 2 && b.PendingSlot != b.LastSlot && sourceV3CASRefValid(b.Pending) &&
		b.Slots[b.PendingSlot-1] == b.Pending.Record && b.Pending.Candidate.Revision == b.Accepted.Revision+1 && b.Pending.Candidate.Pin != b.Accepted.Pin
}
func (j sourceV3CAS) statePath() string { return filepath.Join(j.dir, "source-state-v3.json") }
func (j sourceV3CAS) slotPath(slot uint8) string {
	return filepath.Join(j.dir, fmt.Sprintf("pending-%d.v3", slot))
}
func (j sourceV3CAS) dirOK() bool {
	if !filepath.IsAbs(j.dir) || filepath.Clean(j.dir) != j.dir || validateLocalOperatorDirectory(j.dir) != nil {
		return false
	}
	d, e := os.Open(j.dir)
	if e != nil {
		return false
	}
	defer d.Close()
	rows, e := d.ReadDir(5)
	// ReadDir returns EOF when fewer than 5 entries. Unknown files or
	// leftover temporaries fail closed; no deletion or implicit repair.
	if len(rows) > 4 {
		return false
	}
	for _, r := range rows {
		switch r.Name() {
		case "source-state-v3.json", "source-state-v3.json.lock", "pending-1.v3", "pending-2.v3":
		default:
			return false
		}
		if !r.Type().IsRegular() {
			return false
		}
	}
	return e == nil || e == io.EOF
}
func (j sourceV3CAS) readSlot(slot uint8, hash [32]byte) ([]byte, error) {
	if slot < 1 || slot > 2 || hash == ([32]byte{}) {
		return nil, ErrFloorInvalid
	}
	raw, found, e := readEnrollmentStateBlob(j.slotPath(slot))
	if e != nil || !found || len(raw) > sourceV3PreparedMaxBytes || sha256.Sum256(raw) != hash {
		return nil, ErrFloorInvalid
	}
	return raw, nil
}
func (j sourceV3CAS) read(expected [32]byte) (sourceV3CASRecord, error) {
	var zero sourceV3CASRecord
	if expected == ([32]byte{}) || !j.dirOK() {
		return zero, ErrStoragePathRejected
	}
	raw, found, e := readEnrollmentStateBlob(j.statePath())
	if e != nil || !found || len(raw) > sourceV3CASStateLimit || sha256.Sum256(raw) != expected {
		return zero, ErrFloorInvalid
	}
	var r sourceV3CASRecord
	if json.Unmarshal(raw, &r) != nil || !j.valid(r.Body) || !ed25519.Verify(j.source[:], sourceV3CASMessage(r.Body), r.Signature[:]) {
		return zero, ErrFloorInvalid
	}
	canon, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canon) {
		return zero, ErrFloorInvalid
	}
	if r.Body.LastSlot != 0 {
		if _, e = j.readSlot(r.Body.LastSlot, r.Body.Last.Record); e != nil {
			return zero, e
		}
	}
	if r.Body.PendingSlot != 0 {
		if _, e = j.readSlot(r.Body.PendingSlot, r.Body.Pending.Record); e != nil {
			return zero, e
		}
	}
	return r, nil
}
func (j sourceV3CAS) locked(ctx context.Context, run func() error) (result error) {
	if ctx == nil || ctx.Err() != nil || !j.dirOK() || isNilDependency(j.signer) {
		return ErrStoragePathRejected
	}
	pub, ok := j.signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, j.source[:]) {
		return ErrBindingMismatch
	}
	lockpath, e := validateIdempotencyStorePath(j.statePath() + ".lock")
	if e != nil {
		return e
	}
	lock, e := acquireIdempotencyFileLock(lockpath)
	if e != nil {
		return e
	}
	defer func() {
		if e := lock.Close(); result == nil {
			result = e
		}
	}()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return run()
}
func (j sourceV3CAS) publish(ctx context.Context, b sourceV3CASBody, replace bool) ([32]byte, error) {
	var z [32]byte
	if !j.valid(b) || ctx.Err() != nil {
		return z, ErrFloorInvalid
	}
	sig, e := j.signer.Sign(rand.Reader, sourceV3CASMessage(b), crypto.Hash(0))
	if e != nil || len(sig) != 64 || !ed25519.Verify(j.source[:], sourceV3CASMessage(b), sig) {
		return z, ErrFloorInvalid
	}
	raw, e := json.Marshal(sourceV3CASRecord{Body: b, Signature: [64]byte(sig)})
	if e != nil || len(raw) > sourceV3CASStateLimit {
		return z, ErrFloorInvalid
	}
	if replace {
		e = replaceEnrollmentStateAtomically(j.statePath(), raw)
	} else {
		e = writeEnrollmentStateIntegrityBlobAtomically(j.statePath(), raw)
	}
	if e != nil {
		return z, e
	}
	pin := sha256.Sum256(raw)
	if _, e = j.read(pin); e != nil {
		return z, e
	}
	return pin, nil
}
func (j sourceV3CAS) init(ctx context.Context, head sourceV3CASHead) (pin [32]byte, e error) {
	e = j.locked(ctx, func() error {
		// No recovery or bootstrap over existing slots.
		for i := uint8(1); i <= 2; i++ {
			if _, e := os.Lstat(j.slotPath(i)); !os.IsNotExist(e) {
				return ErrStoragePathRejected
			}
		}
		var err error
		pin, err = j.publish(ctx, sourceV3CASBody{Profile: j.profile, Sequence: 1, Accepted: head}, false)
		return err
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}
func (j sourceV3CAS) prepare(ctx context.Context, expected [32]byte, ref sourceV3CASRef, raw []byte) (pin [32]byte, e error) {
	e = j.locked(ctx, func() error {
		rec, e := j.read(expected)
		if e != nil {
			return e
		}
		b := rec.Body
		if b.PendingSlot != 0 || !sourceV3CASRefValid(ref) || len(raw) == 0 || len(raw) > sourceV3PreparedMaxBytes || sha256.Sum256(raw) != ref.Record || ref.Candidate.Revision != b.Accepted.Revision+1 || ref.Candidate.Pin == b.Accepted.Pin || b.Sequence >= sourceV3CASSeqLimit {
			return ErrBindingMismatch
		}
		slot := uint8(1)
		if b.LastSlot == 1 {
			slot = 2
		}
		old, found, e := readEnrollmentStateBlob(j.slotPath(slot))
		if e != nil {
			return e
		}
		// Only a previously confirmed inactive slot may be overwritten.
		// An exact staged retry is safe following failure before CAS.
		if found {
			if !bytes.Equal(old, raw) {
				if b.Slots[slot-1] == ([32]byte{}) || sha256.Sum256(old) != b.Slots[slot-1] {
					return ErrFloorInvalid
				}
				if e = replaceEnrollmentStateAtomically(j.slotPath(slot), raw); e != nil {
					return e
				}
			}
		} else {
			if b.Slots[slot-1] != ([32]byte{}) {
				return ErrFloorInvalid
			}
			if e = writeEnrollmentStateIntegrityBlobAtomically(j.slotPath(slot), raw); e != nil {
				return e
			}
		}
		if _, e = j.readSlot(slot, ref.Record); e != nil {
			return e
		}
		b.Previous = expected
		b.Sequence++
		b.Pending = ref
		b.PendingSlot = slot
		b.Slots[slot-1] = ref.Record
		pin, e = j.publish(ctx, b, true)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}
func (j sourceV3CAS) confirm(ctx context.Context, expected [32]byte, ref sourceV3CASRef, verified sourceV3CASHead) (pin [32]byte, e error) {
	e = j.locked(ctx, func() error {
		rec, e := j.read(expected)
		if e != nil {
			return e
		}
		b := rec.Body
		if verified != ref.Candidate || !sourceV3CASRefValid(ref) {
			return ErrBindingMismatch
		}
		if b.PendingSlot == 0 && b.Last == ref && b.Accepted == verified {
			pin = expected
			return nil
		}
		if b.PendingSlot == 0 || b.Pending != ref || b.Sequence >= sourceV3CASSeqLimit {
			return ErrBindingMismatch
		}
		b.Previous = expected
		b.Sequence++
		b.Accepted = verified
		b.Last = b.Pending
		b.LastSlot = b.PendingSlot
		b.Pending = sourceV3CASRef{}
		b.PendingSlot = 0
		pin, e = j.publish(ctx, b, true)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}

// Commission only an exact pending genesis. A crash before publication
// cannot bootstrap a new accepted head from mutable gateway disk.
func (j sourceV3CAS) initPending(ctx context.Context, ref sourceV3CASRef, raw []byte) (pin [32]byte, e error) {
	e = j.locked(ctx, func() error {
		if ref.Owner != j.profile || ref.Candidate.Revision != 1 || !sourceV3CASRefValid(ref) || len(raw) == 0 || len(raw) > sourceV3PreparedMaxBytes || sha256.Sum256(raw) != ref.Record {
			return ErrBindingMismatch
		}
		if _, e := os.Lstat(j.statePath()); !os.IsNotExist(e) {
			return ErrStoragePathRejected
		}
		if _, e := os.Lstat(j.slotPath(2)); !os.IsNotExist(e) {
			return ErrStoragePathRejected
		}
		prior, found, e := readEnrollmentStateBlob(j.slotPath(1))
		if e != nil {
			return e
		}
		if found {
			if !bytes.Equal(prior, raw) {
				return ErrFloorInvalid
			}
		} else if e = writeEnrollmentStateIntegrityBlobAtomically(j.slotPath(1), raw); e != nil {
			return e
		}
		if _, e = j.readSlot(1, ref.Record); e != nil {
			return e
		}
		pin, e = j.publish(ctx, sourceV3CASBody{Profile: j.profile, Sequence: 1, Pending: ref, PendingSlot: 1, Slots: [2][32]byte{ref.Record}}, false)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return
}
