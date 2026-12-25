//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Private lab reservation ledger (no authorized-grant state). The caller
// independently holds a pinned expected anchor. Storage cannot infer it.
// Reuse the existing local atomic checkpoint helper, but use distinct V3
// signature domains and profile pin, strict bounded readers and empty roots.
const compactV3SignedMaxBytes = 21504
const compactV3WriterLock = "compact-v3-writer.lock"

type compactV3Store struct{ CheckpointDir, AnchorDir string }
type compactV3Anchor struct {
	Profile              [32]byte
	Revision             uint64
	Checkpoint, Previous [32]byte
}
type compactV3Signed[T any] struct {
	Body      T
	Signature [64]byte
}

func compactV3SignBytes[T any](domain string, b T) ([]byte, error) {
	raw, e := json.Marshal(b)
	if e != nil || len(raw) > compactV3SignedMaxBytes {
		return nil, errLiveLab
	}
	return append([]byte("NBSR isolated compact reservation v3/"+domain+"\x00"), raw...), nil
}
func compactV3Sign[T any](domain string, b T, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errLiveLab
	}
	msg, e := compactV3SignBytes(domain, b)
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(compactV3Signed[T]{b, [64]byte(ed25519.Sign(key, msg))})
	if e != nil || len(raw) > compactV3SignedMaxBytes {
		return nil, errLiveLab
	}
	return raw, nil
}
func compactV3Decode[T any](domain string, raw []byte, pin [32]byte) (T, error) {
	var v compactV3Signed[T]
	var zero T
	if pin == ([32]byte{}) || len(raw) == 0 || len(raw) > compactV3SignedMaxBytes || json.Unmarshal(raw, &v) != nil {
		return zero, errLiveLab
	}
	canon, e := json.Marshal(v)
	msg, f := compactV3SignBytes(domain, v.Body)
	if e != nil || f != nil || !bytes.Equal(raw, canon) || !ed25519.Verify(pin[:], msg, v.Signature[:]) {
		return zero, errLiveLab
	}
	return v.Body, nil
}

// The gateway receives public signed anchor bytes only. The independent role
// must hold its own previous expected head/revision and verify the proposed
// signed checkpoint. A cooperative provider is bounded by the existing proof
// budget; this cannot interrupt an arbitrary non-cooperating implementation.
type compactV3AnchorRequest struct {
	Anchor     compactV3Anchor
	Checkpoint []byte
}

// Public lab-only types for a separately provisioned source/anchor role.
type RoadmapCompactV3Profile = compactRetentionProfileV3
type RoadmapCompactV3AnchorRequest = compactV3AnchorRequest

func RoadmapCompactV3ProfilePin(p RoadmapCompactV3Profile) ([32]byte, error) {
	return compactV3ProfileID(p)
}
func SignRoadmapCompactV3AnchorRequest(p RoadmapCompactV3Profile, r RoadmapCompactV3AnchorRequest, expected [32]byte, revision uint64, key ed25519.PrivateKey) ([]byte, error) {
	return compactV3SignAnchorRequest(p, r, expected, revision, key)
}

type compactV3AnchorProvider func(context.Context, compactV3AnchorRequest) ([]byte, error)

func compactV3GatewayKey(p compactRetentionProfileV3, g ed25519.PrivateKey) bool {
	return len(g) == ed25519.PrivateKeySize && p.Gateway == [32]byte(g.Public().(ed25519.PublicKey))
}

// Source/anchor-side helper: never run by the gateway publisher with a
// private anchor key. expectedPin/revision must come from that role's holder.
// Public source-role request validation for exact independently retained
// expected head. No signer or authority mutation is required for this check.
func VerifyRoadmapCompactV3AnchorRequest(p RoadmapCompactV3Profile, r RoadmapCompactV3AnchorRequest, expectedPin [32]byte, expectedRevision uint64) (RoadmapCompactV3Reservations, error) {
	var zero RoadmapCompactV3Reservations
	id, e := compactV3ProfileID(p)
	b := r.Anchor
	if e != nil || b.Profile != id || b.Previous != expectedPin || (expectedRevision == 0) != (expectedPin == ([32]byte{})) ||
		expectedRevision >= compactV3MaxRevision || b.Revision != expectedRevision+1 || sha256.Sum256(r.Checkpoint) != b.Checkpoint {
		return zero, errLiveLab
	}
	st, e := compactV3Decode[compactV3Reservations]("checkpoint", r.Checkpoint, p.Gateway)
	if e != nil || st.Revision != b.Revision || !validCompactV3Reservations(p, st) {
		return zero, errLiveLab
	}
	return st, nil
}
func compactV3SignAnchorRequest(p compactRetentionProfileV3, r compactV3AnchorRequest, expectedPin [32]byte, expectedRevision uint64, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || p.Anchor != [32]byte(key.Public().(ed25519.PublicKey)) {
		return nil, errLiveLab
	}
	if _, e := VerifyRoadmapCompactV3AnchorRequest(p, r, expectedPin, expectedRevision); e != nil {
		return nil, e
	}
	return compactV3Sign("anchor", r.Anchor, key)
}
func compactV3Records(ctx context.Context, p compactRetentionProfileV3, previous [32]byte, st compactV3Reservations, g ed25519.PrivateKey, provider compactV3AnchorProvider) ([]byte, []byte, [32]byte, error) {
	var zero [32]byte
	if ctx == nil || ctx.Err() != nil || provider == nil || !validCompactV3Reservations(p, st) || !compactV3GatewayKey(p, g) || (st.Revision == 1) != (previous == zero) {
		return nil, nil, zero, errLiveLab
	}
	cp, e := compactV3Sign("checkpoint", st, g)
	if e != nil {
		return nil, nil, zero, e
	}
	requested := compactV3Anchor{st.Profile, st.Revision, sha256.Sum256(cp), previous}
	bounded, cancel := context.WithTimeout(ctx, acpRetentionProofBudgetV2)
	defer cancel()
	ar, e := provider(bounded, compactV3AnchorRequest{requested, bytes.Clone(cp)})
	if e != nil || bounded.Err() != nil || len(ar) == 0 || len(ar) > compactV3SignedMaxBytes {
		return nil, nil, zero, errLiveLab
	}
	ar = bytes.Clone(ar)
	got, e := compactV3Decode[compactV3Anchor]("anchor", ar, p.Anchor)
	if e != nil || got != requested || bounded.Err() != nil {
		return nil, nil, zero, errLiveLab
	}
	return cp, ar, sha256.Sum256(ar), nil
}
func (s compactV3Store) validDirs() bool {
	for _, p := range []string{s.CheckpointDir, s.AnchorDir} {
		if !coldOwnedDir(p) {
			return false
		}
		resolved, e := filepath.EvalSymlinks(p)
		if e != nil || (resolved != p && !(runtime.GOOS == "windows" && strings.EqualFold(resolved, p))) {
			return false
		}
	}
	a, e := os.Stat(s.CheckpointDir)
	b, f := os.Stat(s.AnchorDir)
	if e != nil || f != nil || os.SameFile(a, b) {
		return false
	}
	// No nested directory aliases.
	for _, pair := range [][2]string{{s.CheckpointDir, s.AnchorDir}, {s.AnchorDir, s.CheckpointDir}} {
		rel, e := filepath.Rel(pair[0], pair[1])
		if e != nil {
			if runtime.GOOS == "windows" {
				continue
			}
			return false
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return false
		}
	}
	return true
}
func readCompactV3Bytes(dir string) ([]byte, error) {
	if !coldOwnedDir(dir) {
		return nil, errLiveLab
	}
	path := filepath.Join(dir, coldCheckpointFile)
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > compactV3SignedMaxBytes || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		return nil, errLiveLab
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return nil, errLiveLab
	}
	raw, e := io.ReadAll(io.LimitReader(f, compactV3SignedMaxBytes+1))
	if e != nil || int64(len(raw)) != st.Size() || len(raw) > compactV3SignedMaxBytes {
		return nil, errLiveLab
	}
	return raw, nil
}

// Bounded directory inventory: signed record, at most two fixed replay
// version slots and cooperative writer lock in the checkpoint root only.
// The independently pinned signed commitment selects the current replay
// slot. A crash-left temporary file is uncertain evidence, never ignored.
func compactV3RootInventory(dir string, lockAllowed bool) bool {
	d, e := os.Open(dir)
	if e != nil {
		return false
	}
	rows, e := d.ReadDir(5)
	ce := d.Close()
	if (e != nil && e != io.EOF) || ce != nil || len(rows) == 0 || len(rows) > 4 {
		return false
	}
	found := false
	for _, row := range rows {
		info, e := row.Info()
		if e != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) {
			return false
		}
		switch row.Name() {
		case coldCheckpointFile:
			found = true
		case compactV3WriterLock:
			if !lockAllowed {
				return false
			}
		case "compact-v3-replay-0.bin", "compact-v3-replay-1.bin":
			if !lockAllowed || info.Size() < 1 || info.Size() > int64(compactV3ReplayMaxBytes) {
				return false
			}

		default:
			return false
		}
	}
	return found
}

// Public-only, no signing key, no grant. A partial or rolled-back state
// cannot return a reservation inventory under the external expected pin.
func (s compactV3Store) read(p compactRetentionProfileV3, expected [32]byte) (compactV3Reservations, error) {
	var zero compactV3Reservations
	profile, e := compactV3ProfileID(p)
	if e != nil || expected == ([32]byte{}) || !s.validDirs() || !compactV3RootInventory(s.CheckpointDir, true) || !compactV3RootInventory(s.AnchorDir, false) {
		return zero, errLiveLab
	}
	ar, e := readCompactV3Bytes(s.AnchorDir)
	if e != nil || sha256.Sum256(ar) != expected {
		return zero, errLiveLab
	}
	a, e := compactV3Decode[compactV3Anchor]("anchor", ar, p.Anchor)
	if e != nil || a.Profile != profile || a.Revision == 0 || a.Revision > compactV3MaxRevision || (a.Revision == 1) != (a.Previous == ([32]byte{})) {
		return zero, errLiveLab
	}
	cr, e := readCompactV3Bytes(s.CheckpointDir)
	if e != nil || sha256.Sum256(cr) != a.Checkpoint {
		return zero, errLiveLab
	}
	st, e := compactV3Decode[compactV3Reservations]("checkpoint", cr, p.Gateway)
	if e != nil || st.Revision != a.Revision || !validCompactV3Reservations(p, st) {
		return zero, errLiveLab
	}
	_, i, e := (compactV3ReplayStore{s.CheckpointDir}).read(p, st.Replay)
	if e != nil || !compactV3ReplayMatchesState(st, i) {
		return zero, errLiveLab
	}
	a2, e := readCompactV3Bytes(s.AnchorDir)
	c2, f := readCompactV3Bytes(s.CheckpointDir)
	if e != nil || f != nil || !bytes.Equal(ar, a2) || !bytes.Equal(cr, c2) || !compactV3RootInventory(s.CheckpointDir, true) || !compactV3RootInventory(s.AnchorDir, false) {
		return zero, errLiveLab
	}
	return st, nil
}

// Exclusive file creation prevents cooperating processes from concurrent CAS.
// A stale lock after abrupt termination is not automatically broken.
func (s compactV3Store) withWriter(fn func() error) (result error) {
	if !s.validDirs() {
		return errLiveLab
	}
	path := filepath.Join(s.CheckpointDir, compactV3WriterLock)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return errLiveLab
	}
	st, e := f.Stat()
	if e != nil {
		_ = f.Close()
		return e
	}
	defer func() {
		ce := f.Close()
		now, e := os.Lstat(path)
		if e != nil || !os.SameFile(st, now) {
			result = errors.Join(result, ce, errLiveLab)
			return
		}
		result = errors.Join(result, ce, os.Remove(path))
	}()
	return fn()
}
func compactV3RootEmpty(dir string, lock bool) bool {
	f, e := os.Open(dir)
	if e != nil {
		return false
	}
	defer f.Close()
	rows, e := f.ReadDir(2)
	if e != nil && e != io.EOF {
		return false
	}
	if !lock {
		return len(rows) == 0
	}
	return len(rows) == 1 && rows[0].Name() == compactV3WriterLock && rows[0].Type().IsRegular()
}
func (s compactV3Store) publish(ctx context.Context, p compactRetentionProfileV3, previous [32]byte, st compactV3Reservations, g ed25519.PrivateKey, provider compactV3AnchorProvider) ([32]byte, error) {
	var zero [32]byte
	_, i, e := (compactV3ReplayStore{s.CheckpointDir}).read(p, st.Replay)
	if e != nil || !compactV3ReplayMatchesState(st, i) {
		return zero, errLiveLab
	}
	cp, ar, pin, e := compactV3Records(ctx, p, previous, st, g, provider)
	if e != nil {
		return zero, e
	}
	if ctx.Err() != nil {
		return zero, errLiveLab
	}
	if e = writeColdCheckpoint(s.CheckpointDir, cp); e != nil {
		return zero, e
	}
	if ctx.Err() != nil {
		return zero, errLiveLab
	}
	if e = writeColdCheckpoint(s.AnchorDir, ar); e != nil {
		return zero, e
	}
	got, e := s.read(p, pin)
	if e != nil || got != st || ctx.Err() != nil {
		return zero, errLiveLab
	}
	return pin, nil
}
func (s compactV3Store) provision(ctx context.Context, p compactRetentionProfileV3, g ed25519.PrivateKey, provider compactV3AnchorProvider) ([32]byte, error) {
	var pin [32]byte
	if ctx == nil || ctx.Err() != nil || provider == nil || !compactV3GatewayKey(p, g) {
		return pin, errLiveLab
	}
	e := s.withWriter(func() error {
		if !compactV3RootEmpty(s.CheckpointDir, true) || !compactV3RootEmpty(s.AnchorDir, false) {
			return errLiveLab
		}
		st, e := newCompactV3Reservations(p)
		if e != nil {
			return e
		}
		pin, e = s.publish(ctx, p, [32]byte{}, st, g, provider)
		return e
	})
	if e != nil {
		return [32]byte{}, e
	}
	return pin, nil
}
func (s compactV3Store) reserve(ctx context.Context, p compactRetentionProfileV3, expected [32]byte, g ed25519.PrivateKey, provider compactV3AnchorProvider, owner [32]byte, kind compactV3SlotKind, reference [32]byte) ([32]byte, bool, error) {
	if ctx == nil || ctx.Err() != nil || provider == nil || !compactV3GatewayKey(p, g) {
		return [32]byte{}, false, errLiveLab
	}
	var pin [32]byte
	var changed bool
	e := s.withWriter(func() error {
		st, e := s.read(p, expected)
		if e != nil {
			return e
		}
		records, _, e := (compactV3ReplayStore{s.CheckpointDir}).read(p, st.Replay)
		if e != nil {
			return e
		}
		next, advance, e := compactV3ReserveWithReplay(p, st, owner, kind, reference, records)
		if e != nil {
			return e
		}
		if !advance {
			pin = expected
			return nil
		}
		pin, e = s.publish(ctx, p, expected, next, g, provider)
		changed = e == nil
		return e
	})
	if e != nil {
		return [32]byte{}, false, e
	}
	return pin, changed, nil
}

// Public lab reader for a separately held expected pin. Returns signed
// reservation/lineage evidence only; never enables a new session.
type RoadmapCompactV3Reservations = compactV3Reservations
type RoadmapCompactV3RecoveryContext struct {
	Profile                  RoadmapCompactV3Profile
	CheckpointDir, AnchorDir string
	Expected                 [32]byte
}

func ReadRoadmapCompactV3Promotion(r RoadmapCompactV3RecoveryContext) (RoadmapCompactV3Reservations, error) {
	return (compactV3Store{r.CheckpointDir, r.AnchorDir}).read(r.Profile, r.Expected)
}
