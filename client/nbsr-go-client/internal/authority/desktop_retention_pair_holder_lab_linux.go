//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// Trusted holder outside the source and protected worker rollback roots.
// Its caller retains exact whole-record SHA independently of this storage.
// A locally read digest is never a recovery credential.
type retentionPairHolder struct {
	*retentionAnchor // reuse hardened path and cross-process lock only
}

const retentionPairHolderFile = "retention-pair-head.json"

func newRetentionPairHolder(root string, cfg retentionAnchorConfig, excluded ...string) (*retentionPairHolder, error) {
	if !validRetentionConfig(cfg) || commissionedPrivateDirectory(root) != nil {
		return nil, ErrStoragePathRejected
	}
	for _, v := range excluded {
		if !desktopPolicyRootSeparated(root, v) {
			return nil, ErrStoragePathRejected
		}
	}
	return &retentionPairHolder{&retentionAnchor{path: filepath.Join(root, retentionPairHolderFile), config: cfg}}, nil
}
func (h *retentionPairHolder) read(expected [32]byte) (retentionIndependentReply, error) {
	var zero retentionIndependentReply
	if expected == ([32]byte{}) {
		return zero, ErrFloorInvalid
	}
	p, e := validateIdempotencyStorePath(h.path)
	if e != nil {
		return zero, e
	}
	st, e := os.Lstat(p)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() < 1 || st.Size() >= retentionIndependentMaxFrame {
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
	raw, e := io.ReadAll(io.LimitReader(f, retentionIndependentMaxFrame))
	if e != nil || len(raw) >= retentionIndependentMaxFrame || sha256.Sum256(raw) != expected {
		return zero, ErrFloorInvalid
	}
	defer clear(raw)
	var r retentionIndependentReply
	if json.Unmarshal(raw, &r) != nil || !validRetentionIndependentReply(h.config, r) {
		return zero, ErrFloorInvalid
	}
	canon, e := json.Marshal(r)
	defer clear(canon)
	if e != nil || !bytes.Equal(raw, canon) {
		return zero, ErrFloorInvalid
	}
	return r, nil
}
func (h *retentionPairHolder) load(ctx context.Context, expected [32]byte) (r retentionIndependentReply, e error) {
	if h == nil || expected == ([32]byte{}) {
		return r, ErrFloorInvalid
	}
	e = h.locked(ctx, func() error { var x error; r, x = h.read(expected); return x })
	return
}
func (h *retentionPairHolder) fresh(ctx context.Context) error {
	return h.locked(ctx, func() error {
		if _, e := os.Lstat(h.path); !os.IsNotExist(e) {
			return ErrFloorInvalid
		}
		return nil
	})
}
func (h *retentionPairHolder) commit(ctx context.Context, expected [32]byte, next retentionIndependentReply) (pin [32]byte, e error) {
	if h == nil || !validRetentionIndependentReply(h.config, next) {
		return pin, ErrFloorInvalid
	}
	zero := [32]byte{}
	e = h.locked(ctx, func() error {
		sample := next.ClockRecord.Body.Sample
		if expected == zero {
			if _, e := os.Lstat(h.path); !os.IsNotExist(e) {
				return ErrFloorInvalid
			}
			if sample.Sequence != 1 || sample.Challenge.PriorPin != zero || next.Readback != (retentionFreshReadback{}) {
				return ErrFloorInvalid
			}
		} else {
			prior, e := h.read(expected)
			if e != nil {
				return e
			}
			p := prior.ClockRecord.Body.Sample
			b, n := prior.Record.Body, next.Record.Body
			if p.Sequence == ^uint64(0) || sample.Sequence != p.Sequence+1 || sample.Lower < p.Lower || sample.Upper < p.Upper || next.Clock == prior.Clock || n.SourceRevision < b.SourceRevision || n.SourceRevision-b.SourceRevision > 1 || sample.Challenge.Nonce == p.Challenge.Nonce {
				return ErrFloorInvalid
			}
			if next.Anchor == prior.Anchor {
				if next.Record != prior.Record || next.Readback == (retentionFreshReadback{}) || sample.Challenge.PriorPin != prior.Anchor {
					return ErrFloorInvalid
				}
			} else if next.Readback != (retentionFreshReadback{}) || sample.Challenge.PriorPin != prior.Anchor || n.SourceRevision == b.SourceRevision && n.SourceCheckpoint != b.SourceCheckpoint {
				return ErrFloorInvalid
			}
		}
		raw, e := json.Marshal(next)
		if e != nil || len(raw) >= retentionIndependentMaxFrame || ctx.Err() != nil {
			return ErrFloorInvalid
		}
		defer clear(raw)
		got := sha256.Sum256(raw)
		if e = writeIdempotencySnapshot(h.path, raw); e != nil {
			return e
		}
		r, e := h.read(got)
		if e != nil || r != next || ctx.Err() != nil {
			return ErrFloorInvalid
		}
		pin = got
		return nil
	})
	if e != nil {
		return zero, e
	}
	return pin, nil
}

// Held profile explicitly verifies the caller's independently retained pin
// before opening a worker. Legacy in-memory mode is intentionally unchanged.
func startRetentionIndependentClientHeld(ctx context.Context, w commissionedPinnedWorker, root string, cfg retentionAnchorConfig, h *retentionPairHolder, expected [32]byte) (*retentionIndependentClient, error) {
	if h == nil || h.config != cfg || !desktopPolicyRootSeparated(filepath.Dir(h.path), root) {
		return nil, ErrBindingMismatch
	}
	var previous retentionIndependentReply
	var e error
	if expected == ([32]byte{}) {
		e = h.fresh(ctx)
	} else {
		previous, e = h.load(ctx, expected)
	}
	if e != nil {
		return nil, e
	}
	p, e := startRetentionIndependentClient(ctx, w, root, cfg, previous)
	if e != nil {
		return nil, e
	}
	p.holder, p.holderPin = h, expected
	return p, nil
}
