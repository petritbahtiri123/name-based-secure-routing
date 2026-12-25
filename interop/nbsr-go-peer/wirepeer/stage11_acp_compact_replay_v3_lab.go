//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Replay evidence only, no grants or permissions. Each retirement consumes
// at least three ordinary logical revisions (reserve, promote, retire).
// This conservative global upper limit is independent of client count.
const compactV3ReplayMaxRecords = int((compactV3MaxRevision - compactV3TerminalRevisionReserve - 1) / 3)
const compactV3ReplayHeader = 4 + 32 + 4
const compactV3ReplayRecordBytes = 6*32 + 16 + 3*8
const compactV3ReplayMaxBytes = compactV3ReplayHeader + compactV3ReplayMaxRecords*compactV3ReplayRecordBytes
const compactV3ReplayMagic = "NBR3"

type compactV3ReplayCommitment struct {
	Count uint32
	Root  [32]byte
}
type compactV3ReplayRecord struct {
	Owner, Accepted, Pending, Prior, Successor, Disposition [32]byte
	Request                                                 [16]byte
	Generation, RetiredRevision, PruneRevision              uint64
}
type compactV3ReplayRequest struct {
	Owner   [32]byte
	Request [16]byte
}
type compactV3ReplayIndex struct {
	refs, digests, dispositions map[[32]byte]bool
	requests                    map[compactV3ReplayRequest]bool
	last                        map[[32]byte]compactV3ReplayRecord
	revisions                   map[uint64]bool
}

func (i compactV3ReplayIndex) reference(ref [32]byte) bool { return i.refs[ref] }
func (i compactV3ReplayIndex) digest(d [32]byte) bool      { return i.digests[d] }
func (i compactV3ReplayIndex) request(owner [32]byte, req [16]byte) bool {
	return i.requests[compactV3ReplayRequest{owner, req}]
}

func compactV3ReplayValidCommit(c compactV3ReplayCommitment) bool {
	return c.Count <= uint32(compactV3ReplayMaxRecords) && (c.Count == 0) == (c.Root == ([32]byte{}))
}
func compactV3ReplayRoot(raw []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("NBSR isolated compact replay ledger v3\x00"))
	h.Write(raw)
	return [32]byte(h.Sum(nil))
}
func compactV3ReplayIndexFor(p compactRetentionProfileV3, rows []compactV3ReplayRecord) (compactV3ReplayIndex, error) {
	var zero compactV3ReplayIndex
	if _, e := compactV3ProfileID(p); e != nil || len(rows) > compactV3ReplayMaxRecords {
		return zero, errLiveLab
	}
	i := compactV3ReplayIndex{
		refs: make(map[[32]byte]bool, 2*len(rows)), digests: make(map[[32]byte]bool, 2*len(rows)), dispositions: make(map[[32]byte]bool, len(rows)),
		requests: make(map[compactV3ReplayRequest]bool, len(rows)), last: make(map[[32]byte]compactV3ReplayRecord, p.OwnerCount), revisions: make(map[uint64]bool, 2*len(rows)),
	}
	var lastRev uint64
	z := [32]byte{}
	for n, r := range rows {
		key := compactV3ReplayRequest{r.Owner, r.Request}
		prev, have := i.last[r.Owner]
		if !compactV3OwnerKnown(p, r.Owner) || r.Accepted == z || r.Pending == z || r.Accepted == r.Pending || r.Prior == z || r.Successor == z || r.Prior == r.Successor || r.Disposition == z || r.Request == ([16]byte{}) ||
			r.Generation < 2 || r.Generation > compactV3MaxRevision ||
			r.RetiredRevision < 2 || r.RetiredRevision >= r.PruneRevision || r.PruneRevision <= lastRev || r.PruneRevision > compactV3MaxRevision-compactV3TerminalRevisionReserve || r.PruneRevision < 1+3*uint64(n+1) ||
			i.refs[r.Accepted] || i.refs[r.Pending] || i.digests[r.Successor] || i.dispositions[r.Disposition] || i.requests[key] || i.revisions[r.RetiredRevision] || i.revisions[r.PruneRevision] {
			return zero, errLiveLab
		}
		// The only intentional repeated digest is the exact prior of
		// adjacent generations of the same owner, never a new successor.
		if (!have && (r.Generation != 2 || i.digests[r.Prior])) || (have && (r.Generation != prev.Generation+1 || r.Prior != prev.Successor || r.RetiredRevision <= prev.RetiredRevision)) {
			return zero, errLiveLab
		}
		i.refs[r.Accepted], i.refs[r.Pending], i.digests[r.Prior], i.digests[r.Successor], i.dispositions[r.Disposition], i.requests[key], i.revisions[r.RetiredRevision], i.revisions[r.PruneRevision] = true, true, true, true, true, true, true, true
		i.last[r.Owner] = r
		lastRev = r.PruneRevision
	}
	return i, nil
}
func compactV3ReplayEncode(p compactRetentionProfileV3, rows []compactV3ReplayRecord) ([]byte, compactV3ReplayCommitment, error) {
	var zero compactV3ReplayCommitment
	id, e := compactV3ProfileID(p)
	if e != nil {
		return nil, zero, e
	}
	if _, e = compactV3ReplayIndexFor(p, rows); e != nil {
		return nil, zero, e
	}
	if len(rows) == 0 {
		return nil, zero, nil
	}
	raw := make([]byte, 0, compactV3ReplayHeader+len(rows)*compactV3ReplayRecordBytes)
	raw = append(raw, compactV3ReplayMagic...)
	raw = append(raw, id[:]...)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(rows)))
	for _, r := range rows {
		for _, v := range [][32]byte{r.Owner, r.Accepted, r.Pending, r.Prior, r.Successor, r.Disposition} {
			raw = append(raw, v[:]...)
		}
		raw = append(raw, r.Request[:]...)
		for _, v := range []uint64{r.Generation, r.RetiredRevision, r.PruneRevision} {
			raw = binary.BigEndian.AppendUint64(raw, v)
		}
	}
	return raw, compactV3ReplayCommitment{uint32(len(rows)), compactV3ReplayRoot(raw)}, nil
}
func compactV3ReplayDecode(p compactRetentionProfileV3, c compactV3ReplayCommitment, raw []byte) ([]compactV3ReplayRecord, compactV3ReplayIndex, error) {
	var zero compactV3ReplayIndex
	id, e := compactV3ProfileID(p)
	if e != nil || !compactV3ReplayValidCommit(c) {
		return nil, zero, errLiveLab
	}
	if c.Count == 0 {
		if len(raw) != 0 {
			return nil, zero, errLiveLab
		}
		i, e := compactV3ReplayIndexFor(p, nil)
		return nil, i, e
	}
	size := compactV3ReplayHeader + int(c.Count)*compactV3ReplayRecordBytes
	if len(raw) != size || size > compactV3ReplayMaxBytes || string(raw[:4]) != compactV3ReplayMagic || !bytes.Equal(raw[4:36], id[:]) ||
		binary.BigEndian.Uint32(raw[36:40]) != c.Count || compactV3ReplayRoot(raw) != c.Root {
		return nil, zero, errLiveLab
	}
	rows := make([]compactV3ReplayRecord, int(c.Count))
	at := compactV3ReplayHeader
	for j := range rows {
		r := &rows[j]
		for _, v := range []*[32]byte{&r.Owner, &r.Accepted, &r.Pending, &r.Prior, &r.Successor, &r.Disposition} {
			copy(v[:], raw[at:at+32])
			at += 32
		}
		copy(r.Request[:], raw[at:at+16])
		at += 16
		for _, v := range []*uint64{&r.Generation, &r.RetiredRevision, &r.PruneRevision} {
			*v = binary.BigEndian.Uint64(raw[at : at+8])
			at += 8
		}
	}
	i, e := compactV3ReplayIndexFor(p, rows)
	if e != nil {
		return nil, zero, e
	}
	return rows, i, nil
}

// Two fixed version slots. Only the count and root in the independently
// expected signed checkpoint select the active slot: never infer newest
// from a filename. Stage writes the inactive slot, fsync/readback, preserving
// the current version. Caller MUST hold the enclosing checked checkpoint CAS
// lock from current pin verification until signed checkpoint publication.
// This helper alone does not authorize a retirement or update its head.
type compactV3ReplayStore struct{ Dir string }

func compactV3ReplaySlot(count uint32) string {
	if count%2 == 0 {
		return "compact-v3-replay-0.bin"
	}
	return "compact-v3-replay-1.bin"
}
func (s compactV3ReplayStore) validDir() bool {
	if !coldOwnedDir(s.Dir) {
		return false
	}
	r, e := filepath.EvalSymlinks(s.Dir)
	return e == nil && (r == s.Dir || (runtime.GOOS == "windows" && strings.EqualFold(r, s.Dir)))
}
func compactV3ReplayRegular(path string) (os.FileInfo, error) {
	st, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > int64(compactV3ReplayMaxBytes) || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		return nil, errLiveLab
	}
	return st, nil
}
func (s compactV3ReplayStore) read(p compactRetentionProfileV3, c compactV3ReplayCommitment) ([]compactV3ReplayRecord, compactV3ReplayIndex, error) {
	var zero compactV3ReplayIndex
	if !s.validDir() || !compactV3ReplayValidCommit(c) {
		return nil, zero, errLiveLab
	}
	if c.Count == 0 {
		return compactV3ReplayDecode(p, c, nil)
	}
	path := filepath.Join(s.Dir, compactV3ReplaySlot(c.Count))
	st, e := compactV3ReplayRegular(path)
	if e != nil || st.Size() != int64(compactV3ReplayHeader+int(c.Count)*compactV3ReplayRecordBytes) {
		return nil, zero, errLiveLab
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, zero, e
	}
	defer f.Close()
	now, e := f.Stat()
	if e != nil || !os.SameFile(st, now) {
		return nil, zero, errLiveLab
	}
	raw, e := io.ReadAll(io.LimitReader(f, int64(compactV3ReplayMaxBytes)+1))
	if e != nil || int64(len(raw)) != st.Size() {
		return nil, zero, errLiveLab
	}
	return compactV3ReplayDecode(p, c, raw)
}
func (s compactV3ReplayStore) stage(p compactRetentionProfileV3, previous compactV3ReplayCommitment, r compactV3ReplayRecord) (compactV3ReplayCommitment, error) {
	var zero compactV3ReplayCommitment
	rows, _, e := s.read(p, previous)
	if e != nil || len(rows) >= compactV3ReplayMaxRecords {
		return zero, errLiveLab
	}
	rows = append(rows, r)
	raw, next, e := compactV3ReplayEncode(p, rows)
	if e != nil {
		return zero, e
	}
	path := filepath.Join(s.Dir, compactV3ReplaySlot(next.Count))
	if _, e = compactV3ReplayRegular(path); e != nil && !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	f, e := os.CreateTemp(s.Dir, ".compact-v3-replay-")
	if e != nil {
		return zero, e
	}
	name := f.Name()
	defer os.Remove(name)
	n, e := f.Write(raw)
	if n != len(raw) && e == nil {
		e = io.ErrShortWrite
	}
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return zero, e
	}
	if e = os.Rename(name, path); e != nil {
		return zero, e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(s.Dir)
		if e != nil {
			return zero, e
		}
		if e = errors.Join(d.Sync(), d.Close()); e != nil {
			return zero, e
		}
	}
	got, _, e := s.read(p, next)
	if e != nil || len(got) != len(rows) || got[len(got)-1] != r {
		return zero, errLiveLab
	}
	return next, nil
}

// Validate the retained state against the authenticated retired prefix.
// Its only permitted digest overlap is the first retained transition's
// prior with the last retired successor for that same owner.
func compactV3ReplayMatchesState(s compactV3Reservations, i compactV3ReplayIndex) bool {
	for _, r := range i.last {
		if r.PruneRevision > s.Revision {
			return false
		}
	}
	for _, row := range s.Owners {
		last, has := i.last[row.Owner]
		if has && (row.Latest == (compactV3Slot{}) || row.Lineage.Generation < last.Generation+2 ||
			i.digest(row.Lineage.Current) || i.digest(row.Lineage.Prior)) {
			return false
		}
		first := true
		slots := [...]compactV3Slot{row.History[0], row.History[1], row.Latest, row.Pending, row.Terminal}
		for _, slot := range slots {
			if slot != (compactV3Slot{}) && (i.reference(slot.Reference) || i.revisions[slot.Revision]) {
				return false
			}
		}
		for j, m := range [...]compactV3HistoryMeta{row.HistoryMeta[0], row.HistoryMeta[1], row.LatestMeta} {
			if m == (compactV3HistoryMeta{}) {
				continue
			}
			if i.reference(m.Pending) || i.request(row.Owner, m.Request) || i.digest(m.Successor) {
				return false
			}
			if first && has {
				if m.Generation != last.Generation+1 || m.Prior != last.Successor || slots[j].Revision <= last.RetiredRevision {
					return false
				}
			} else if i.digest(m.Prior) {
				return false
			}
			first = false
		}
		if has && first {
			return false
		}
	}
	return true
}
func compactV3ReplayForState(p compactRetentionProfileV3, s compactV3Reservations, records []compactV3ReplayRecord) (compactV3ReplayIndex, error) {
	var zero compactV3ReplayIndex
	_, commit, e := compactV3ReplayEncode(p, records)
	if e != nil || commit != s.Replay {
		return zero, errLiveLab
	}
	i, e := compactV3ReplayIndexFor(p, records)
	if e != nil || !compactV3ReplayMatchesState(s, i) {
		return zero, errLiveLab
	}
	return i, nil
}
