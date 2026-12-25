//go:build roadmap_fixture

package authority

// An optional lab control-plane boundary, never consulted on packet forwarding.
// The expected pin must be retained outside the source/anchor rollback domain.
// The clock provider is independently provisioned and must honor cancellation;
// its signature authenticates an asserted interval, not physical UTC accuracy.
import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"
)

const retentionAnchorFile = "retention-head.json"
const retentionAnchorMaxBytes = 8192
const retentionClockMaxWidth = 2
const retentionClockBudget = 2 * time.Second

type retentionAnchorConfig struct {
	Scope                          [32]byte
	SourceOperator, Profile        string
	SourcePin, AnchorPin, ClockPin [32]byte
}
type retentionClockChallenge struct {
	Scope, PriorPin, Nonce [32]byte
	SourceRevision         AuthorityGeneration
	SourceCheckpoint       CheckpointDigest
}
type retentionClockSample struct {
	Challenge              retentionClockChallenge
	Sequence, Lower, Upper uint64
	Signature              [64]byte
}
type retentionClockProvider func(context.Context, retentionClockChallenge) (retentionClockSample, error)
type retentionAnchorBody struct {
	Config           retentionAnchorConfig
	SourceRevision   AuthorityGeneration
	SourceCheckpoint CheckpointDigest
	SourceSignature  [64]byte
	Clock            retentionClockSample
}
type retentionAnchorRecord struct {
	Body      retentionAnchorBody
	Signature [64]byte
}
type retentionAnchorHead struct {
	Record retentionAnchorRecord
	Body   retentionAnchorBody
	Pin    [32]byte
}
type retentionAnchor struct {
	path   string
	config retentionAnchorConfig
	signer crypto.Signer
}

func retentionClockSigningBytes(s retentionClockSample) []byte {
	p := struct {
		Challenge              retentionClockChallenge
		Sequence, Lower, Upper uint64
	}{s.Challenge, s.Sequence, s.Lower, s.Upper}
	raw, _ := json.Marshal(p)
	return append([]byte("NBSR retention lab clock sample v1\x00"), raw...)
}
func retentionAnchorSigningBytes(b retentionAnchorBody) []byte {
	raw, _ := json.Marshal(b)
	return append([]byte("NBSR retention lab independent head v1\x00"), raw...)
}
func validRetentionConfig(c retentionAnchorConfig) bool {
	z := [32]byte{}
	return c.Scope != z && validTextID(c.SourceOperator) && validTextID(c.Profile) &&
		c.SourcePin != z && c.AnchorPin != z && c.ClockPin != z && c.SourcePin != c.AnchorPin && c.SourcePin != c.ClockPin && c.AnchorPin != c.ClockPin
}
func retentionSourceVerified(c retentionAnchorConfig, f SignedGenerationFloor) bool {
	if f.SourceOperator != c.SourceOperator || f.Profile != c.Profile || f.Generation == 0 || f.Checkpoint == (CheckpointDigest{}) || len(f.SignedEvidence) != ed25519.SignatureSize {
		return false
	}
	m := append([]byte(desktopPolicyDomain), c.Scope[:]...)
	m = append(m, f.Checkpoint[:]...)
	m = binary.BigEndian.AppendUint64(m, uint64(f.Generation))
	return ed25519.Verify(c.SourcePin[:], m, f.SignedEvidence)
}
func retentionClockVerified(c retentionAnchorConfig, s retentionClockSample, ch retentionClockChallenge) bool {
	return ch.Scope == c.Scope && ch.Nonce != ([32]byte{}) && ch.SourceRevision != 0 && ch.SourceCheckpoint != (CheckpointDigest{}) &&
		s.Challenge == ch && s.Sequence > 0 && s.Lower > 0 && validUnixTime(s.Lower) && validUnixTime(s.Upper) &&
		s.Upper >= s.Lower && s.Upper-s.Lower <= retentionClockMaxWidth &&
		ed25519.Verify(c.ClockPin[:], retentionClockSigningBytes(s), s.Signature[:])
}
func retentionRecordValid(c retentionAnchorConfig, r retentionAnchorRecord) bool {
	b := r.Body
	return b.Config == c &&
		retentionSourceVerified(c, SignedGenerationFloor{SourceOperator: c.SourceOperator, Profile: c.Profile, Generation: b.SourceRevision, Checkpoint: b.SourceCheckpoint, SignedEvidence: b.SourceSignature[:]}) &&
		b.Clock.Challenge.SourceRevision == b.SourceRevision && b.Clock.Challenge.SourceCheckpoint == b.SourceCheckpoint &&
		retentionClockVerified(c, b.Clock, b.Clock.Challenge) &&
		ed25519.Verify(c.AnchorPin[:], retentionAnchorSigningBytes(b), r.Signature[:])
}
func newRetentionAnchor(dir string, c retentionAnchorConfig, signer crypto.Signer) (*retentionAnchor, error) {
	if !validRetentionConfig(c) || isNilDependency(signer) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrInvalidAuthority
	}
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, c.AnchorPin[:]) {
		return nil, ErrBindingMismatch
	}
	return &retentionAnchor{path: filepath.Join(dir, retentionAnchorFile), config: c, signer: signer}, nil
}
func (a *retentionAnchor) locked(ctx context.Context, run func() error) (result error) {
	if ctx == nil {
		return ErrInvalidAuthority
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if validateLocalOperatorDirectory(filepath.Dir(a.path)) != nil {
		return ErrStoragePathRejected
	}
	if _, e := validateIdempotencyStorePath(a.path); e != nil {
		return e
	}
	lockpath, e := validateIdempotencyStorePath(a.path + ".lock")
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
	if e = ctx.Err(); e != nil {
		return e
	}
	return run()
}
func (a *retentionAnchor) read(expected [32]byte) (retentionAnchorHead, error) {
	var zero retentionAnchorHead
	if expected == ([32]byte{}) {
		return zero, ErrFloorInvalid
	}
	p, e := validateIdempotencyStorePath(a.path)
	if e != nil {
		return zero, e
	}
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > retentionAnchorMaxBytes {
		return zero, ErrFloorInvalid
	}
	f, e := os.Open(p)
	if e != nil {
		return zero, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(st, actual) {
		return zero, ErrFloorInvalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, retentionAnchorMaxBytes+1))
	if e != nil || len(raw) > retentionAnchorMaxBytes || sha256.Sum256(raw) != expected {
		return zero, ErrFloorInvalid
	}
	var rec retentionAnchorRecord
	if json.Unmarshal(raw, &rec) != nil || !retentionRecordValid(a.config, rec) {
		return zero, ErrFloorInvalid
	}
	canonical, e := json.Marshal(rec)
	if e != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrFloorInvalid
	}
	return retentionAnchorHead{Record: rec, Body: rec.Body, Pin: expected}, nil
}

// Obtain evidence outside the file lock. Stale callers fail the subsequent CAS;
// a provider may not substitute a previously signed response for this challenge.
func (a *retentionAnchor) observe(ctx context.Context, previous [32]byte, source SignedGenerationFloor, provider retentionClockProvider) (retentionAnchorBody, error) {
	var zero retentionAnchorBody
	if ctx == nil || provider == nil || !retentionSourceVerified(a.config, source) {
		return zero, ErrBindingMismatch
	}
	ch := retentionClockChallenge{Scope: a.config.Scope, PriorPin: previous, SourceRevision: source.Generation, SourceCheckpoint: source.Checkpoint}
	if _, e := rand.Read(ch.Nonce[:]); e != nil {
		return zero, e
	}
	bounded, cancel := context.WithTimeout(ctx, retentionClockBudget)
	defer cancel()
	start := time.Now()
	sample, e := provider(bounded, ch)
	if e != nil {
		return zero, e
	}
	if bounded.Err() != nil || time.Since(start) >= retentionClockBudget || !retentionClockVerified(a.config, sample, ch) {
		return zero, ErrFloorInvalid
	}
	return retentionAnchorBody{Config: a.config, SourceRevision: source.Generation, SourceCheckpoint: source.Checkpoint, SourceSignature: [64]byte(source.SignedEvidence), Clock: sample}, nil
}
func (a *retentionAnchor) write(ctx context.Context, b retentionAnchorBody) (retentionAnchorHead, error) {
	var zero retentionAnchorHead
	sig, e := a.signer.Sign(rand.Reader, retentionAnchorSigningBytes(b), crypto.Hash(0))
	if e != nil || len(sig) != ed25519.SignatureSize {
		return zero, ErrInvalidAuthority
	}
	rec := retentionAnchorRecord{Body: b, Signature: [64]byte(sig)}
	if !retentionRecordValid(a.config, rec) {
		return zero, ErrInvalidAuthority
	}
	raw, e := json.Marshal(rec)
	if e != nil || len(raw) > retentionAnchorMaxBytes {
		return zero, ErrInvalidAuthority
	}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	if e = writeIdempotencySnapshot(a.path, raw); e != nil {
		return zero, e
	}
	return a.read(sha256.Sum256(raw))
}
func provisionRetentionAnchor(ctx context.Context, dir string, c retentionAnchorConfig, signer crypto.Signer, source SignedGenerationFloor, provider retentionClockProvider) (*retentionAnchor, retentionAnchorHead, error) {
	var zero retentionAnchorHead
	a, e := newRetentionAnchor(dir, c, signer)
	if e != nil {
		return nil, zero, e
	}
	b, e := a.observe(ctx, [32]byte{}, source, provider)
	if e != nil {
		return nil, zero, e
	}
	// Explicit create-only provisioning; never recover or reuse an old directory.
	if e = CreateLocalOperatorDirectory(dir); e != nil {
		return nil, zero, e
	}
	var h retentionAnchorHead
	e = a.locked(ctx, func() error {
		if _, e := os.Lstat(a.path); !os.IsNotExist(e) {
			return ErrFloorInvalid
		}
		var e error
		h, e = a.write(ctx, b)
		return e
	})
	if e != nil {
		return nil, zero, e
	}
	return a, h, nil
}
func openRetentionAnchor(ctx context.Context, dir string, c retentionAnchorConfig, signer crypto.Signer, expected [32]byte) (*retentionAnchor, retentionAnchorHead, error) {
	var zero retentionAnchorHead
	a, e := newRetentionAnchor(dir, c, signer)
	if e != nil {
		return nil, zero, e
	}
	var h retentionAnchorHead
	e = a.locked(ctx, func() error { var e error; h, e = a.read(expected); return e })
	if e != nil {
		return nil, zero, e
	}
	return a, h, nil
}
func (a *retentionAnchor) advance(ctx context.Context, expected [32]byte, source SignedGenerationFloor, provider retentionClockProvider) (retentionAnchorHead, error) {
	var zero retentionAnchorHead
	if expected == ([32]byte{}) {
		return zero, ErrFloorInvalid
	}
	b, e := a.observe(ctx, expected, source, provider)
	if e != nil {
		return zero, e
	}
	var h retentionAnchorHead
	e = a.locked(ctx, func() error {
		old, e := a.read(expected)
		if e != nil {
			return e
		}
		if b.SourceRevision < old.Body.SourceRevision ||
			(b.SourceRevision == old.Body.SourceRevision && b.SourceCheckpoint != old.Body.SourceCheckpoint) ||
			(b.SourceRevision > old.Body.SourceRevision && b.SourceRevision-old.Body.SourceRevision != 1) ||
			b.Clock.Sequence <= old.Body.Clock.Sequence || b.Clock.Lower < old.Body.Clock.Lower || b.Clock.Upper < old.Body.Clock.Upper {
			return ErrFloorInvalid
		}
		h, e = a.write(ctx, b)
		return e
	})
	if e != nil {
		return zero, e
	}
	return h, nil
}
