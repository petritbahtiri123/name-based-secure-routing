//go:build roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"math"
	"os"
	"path/filepath"
)

// This lab control-plane clock requires a separately held current state pin.
// It never takes clock time or a sequence from a source request.
const retentionDurableClockFile = "retention-clock-head.json"

type retentionClockInterval func(context.Context) (uint64, uint64, error)
type retentionDurableClockBody struct {
	Config retentionAnchorConfig
	Sample retentionClockSample
}
type retentionDurableClockRecord struct {
	Body      retentionDurableClockBody
	Signature [64]byte
}
type retentionDurableClockHead struct {
	Record retentionDurableClockRecord
	Sample retentionClockSample
	Pin    [32]byte
}
type retentionDurableClock struct {
	*retentionAnchor // only reuses private path and cross-process lock
}

func retentionDurableClockSigningBytes(b retentionDurableClockBody) []byte {
	raw, _ := json.Marshal(b)
	return append([]byte("NBSR retention lab durable clock state v1\x00"), raw...)
}

func newRetentionDurableClock(dir string, c retentionAnchorConfig, key crypto.Signer) (*retentionDurableClock, error) {
	if !validRetentionConfig(c) || isNilDependency(key) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrInvalidAuthority
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, c.ClockPin[:]) {
		return nil, ErrBindingMismatch
	}
	return &retentionDurableClock{&retentionAnchor{path: filepath.Join(dir, retentionDurableClockFile), config: c, signer: key}}, nil
}

func (d *retentionDurableClock) readClock(expected [32]byte) (retentionDurableClockHead, error) {
	var zero retentionDurableClockHead
	if expected == ([32]byte{}) {
		return zero, ErrFloorInvalid
	}
	path, e := validateIdempotencyStorePath(d.path)
	if e != nil {
		return zero, e
	}
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > retentionAnchorMaxBytes {
		return zero, ErrFloorInvalid
	}
	f, e := os.Open(path)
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
	var r retentionDurableClockRecord
	if json.Unmarshal(raw, &r) != nil || r.Body.Config != d.config || !retentionClockVerified(d.config, r.Body.Sample, r.Body.Sample.Challenge) || !ed25519.Verify(d.config.ClockPin[:], retentionDurableClockSigningBytes(r.Body), r.Signature[:]) {
		return zero, ErrFloorInvalid
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canonical) {
		return zero, ErrFloorInvalid
	}
	return retentionDurableClockHead{Record: r, Sample: r.Body.Sample, Pin: expected}, nil
}

func (d *retentionDurableClock) sampleInterval(ctx context.Context, f SignedGenerationFloor, ch retentionClockChallenge, clock retentionClockInterval) (retentionClockSample, error) {
	var zero retentionClockSample
	if ctx == nil || ctx.Err() != nil || clock == nil || !retentionSourceVerified(d.config, f) || ch.Scope != d.config.Scope || ch.Nonce == ([32]byte{}) || ch.SourceRevision != f.Generation || ch.SourceCheckpoint != f.Checkpoint {
		return zero, ErrBindingMismatch
	}
	low, high, e := clock(ctx)
	if e != nil {
		return zero, e
	}
	if ctx.Err() != nil || low == 0 || !validUnixTime(low) || !validUnixTime(high) || high < low || high-low > retentionClockMaxWidth {
		return zero, ErrFloorInvalid
	}
	return retentionClockSample{Challenge: ch, Lower: low, Upper: high}, nil
}

func (d *retentionDurableClock) writeClock(ctx context.Context, s retentionClockSample, seq uint64) (retentionDurableClockHead, error) {
	var zero retentionDurableClockHead
	if ctx.Err() != nil || seq == 0 {
		return zero, ErrFloorInvalid
	}
	s.Sequence = seq
	sig, e := d.signer.Sign(rand.Reader, retentionClockSigningBytes(s), crypto.Hash(0))
	if e != nil || len(sig) != ed25519.SignatureSize {
		return zero, ErrInvalidAuthority
	}
	s.Signature = [64]byte(sig)
	if !retentionClockVerified(d.config, s, s.Challenge) {
		return zero, ErrFloorInvalid
	}
	b := retentionDurableClockBody{Config: d.config, Sample: s}
	sig, e = d.signer.Sign(rand.Reader, retentionDurableClockSigningBytes(b), crypto.Hash(0))
	if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(d.config.ClockPin[:], retentionDurableClockSigningBytes(b), sig) {
		return zero, ErrInvalidAuthority
	}
	raw, e := json.Marshal(retentionDurableClockRecord{Body: b, Signature: [64]byte(sig)})
	if e != nil || len(raw) > retentionAnchorMaxBytes || ctx.Err() != nil {
		return zero, ErrFloorInvalid
	}
	if e = writeIdempotencySnapshot(d.path, raw); e != nil {
		return zero, e
	}
	// No signed response is released before the durable readback.
	return d.readClock(sha256.Sum256(raw))
}

func provisionRetentionDurableClock(ctx context.Context, dir string, c retentionAnchorConfig, key crypto.Signer, f SignedGenerationFloor, ch retentionClockChallenge, clock retentionClockInterval) (*retentionDurableClock, retentionDurableClockHead, error) {
	var zero retentionDurableClockHead
	d, e := newRetentionDurableClock(dir, c, key)
	if e != nil || ctx == nil {
		return nil, zero, ErrInvalidAuthority
	}
	bounded, cancel := context.WithTimeout(ctx, retentionClockBudget)
	defer cancel()
	s, e := d.sampleInterval(bounded, f, ch, clock)
	if e != nil {
		return nil, zero, e
	}
	if e = CreateLocalOperatorDirectory(dir); e != nil {
		return nil, zero, e
	}
	var h retentionDurableClockHead
	e = d.locked(bounded, func() error {
		if _, e := os.Lstat(d.path); !os.IsNotExist(e) {
			return ErrFloorInvalid
		}
		h, e = d.writeClock(bounded, s, 1)
		return e
	})
	if e != nil {
		return nil, zero, e
	}
	return d, h, nil
}

func openRetentionDurableClock(ctx context.Context, dir string, c retentionAnchorConfig, key crypto.Signer, expected [32]byte) (*retentionDurableClock, error) {
	d, e := newRetentionDurableClock(dir, c, key)
	if e != nil {
		return nil, e
	}
	e = d.locked(ctx, func() error { _, e := d.readClock(expected); return e })
	if e != nil {
		return nil, e
	}
	return d, nil
}

func (d *retentionDurableClock) advance(ctx context.Context, expected [32]byte, f SignedGenerationFloor, ch retentionClockChallenge, clock retentionClockInterval) (retentionDurableClockHead, error) {
	var zero retentionDurableClockHead
	if d == nil || ctx == nil || expected == ([32]byte{}) {
		return zero, ErrFloorInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, retentionClockBudget)
	defer cancel()
	s, e := d.sampleInterval(bounded, f, ch, clock)
	if e != nil {
		return zero, e
	}
	var h retentionDurableClockHead
	e = d.locked(bounded, func() error {
		old, e := d.readClock(expected)
		if e != nil {
			return e
		}
		p := old.Sample
		if s.Challenge.Nonce == p.Challenge.Nonce || s.Challenge.SourceRevision < p.Challenge.SourceRevision ||
			(s.Challenge.SourceRevision == p.Challenge.SourceRevision && s.Challenge.SourceCheckpoint != p.Challenge.SourceCheckpoint) ||
			(s.Challenge.SourceRevision > p.Challenge.SourceRevision && s.Challenge.SourceRevision-p.Challenge.SourceRevision != 1) ||
			s.Lower < p.Lower || s.Upper < p.Upper || p.Sequence == math.MaxUint64 {
			return ErrFloorInvalid
		}
		h, e = d.writeClock(bounded, s, p.Sequence+1)
		return e
	})
	if e != nil {
		return zero, e
	}
	return h, nil
}
