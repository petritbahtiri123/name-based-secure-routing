//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
)

// The trusted external control holder supplies both exact expected pins;
// neither can be learned from a restored source or an untrusted role root.
// These bounded same-host laboratory records are not a network protocol.
type retentionIndependentRequest struct {
	Op            string
	Config        retentionAnchorConfig
	Source        SignedGenerationFloor
	Anchor, Clock [32]byte
	Challenge     retentionClockChallenge
}
type retentionIndependentReply struct {
	ClockRecord   retentionDurableClockRecord
	Anchor, Clock [32]byte
	Record        retentionAnchorRecord
	Readback      retentionFreshReadback
}

func runRetentionIndependent(ctx context.Context, root string, q retentionIndependentRequest, timeSource retentionClockInterval) (retentionIndependentReply, error) {
	var zero retentionIndependentReply
	if ctx == nil || ctx.Err() != nil || commissionedPrivateDirectory(root) != nil || !validRetentionConfig(q.Config) || !retentionSourceVerified(q.Config, q.Source) {
		return zero, ErrInvalidAuthority
	}
	cfg := q.Config
	keys := filepath.Join(root, "keys")
	if commissionedPrivateDirectory(keys) != nil {
		return zero, ErrStoragePathRejected
	}
	anchorKey, e := OpenDesktopLabProtectedKey(filepath.Join(keys, "retention-anchor.key"), cfg.AnchorPin)
	if e != nil {
		return zero, e
	}
	defer clear(anchorKey)
	clockKey, e := OpenDesktopLabProtectedKey(filepath.Join(keys, "retention-clock.key"), cfg.ClockPin)
	if e != nil {
		return zero, e
	}
	defer clear(clockKey)

	return runRetentionIndependentWithKeys(ctx, root, q, timeSource, anchorKey, clockKey)
}

func runRetentionIndependentWithKeys(ctx context.Context, root string, q retentionIndependentRequest, timeSource retentionClockInterval, anchorKey, clockKey ed25519.PrivateKey) (retentionIndependentReply, error) {
	var zero retentionIndependentReply
	empty := [32]byte{}
	emptyChallenge := retentionClockChallenge{}
	if ctx == nil || ctx.Err() != nil || timeSource == nil || commissionedPrivateDirectory(root) != nil || !validRetentionConfig(q.Config) || !retentionSourceVerified(q.Config, q.Source) {
		return zero, ErrInvalidAuthority
	}
	cfg := q.Config
	if len(anchorKey) != ed25519.PrivateKeySize || len(clockKey) != ed25519.PrivateKeySize || !bytes.Equal(anchorKey.Public().(ed25519.PublicKey), cfg.AnchorPin[:]) || !bytes.Equal(clockKey.Public().(ed25519.PublicKey), cfg.ClockPin[:]) {
		return zero, ErrBindingMismatch
	}
	anchorDir, clockDir := filepath.Join(root, "anchor"), filepath.Join(root, "clock")
	keys := filepath.Join(root, "keys")
	if commissionedPrivateDirectory(keys) != nil || !desktopPolicyRootSeparated(anchorDir, clockDir) {
		return zero, ErrStoragePathRejected
	}
	switch q.Op {
	case "provision":
		if q.Anchor != empty || q.Clock != empty || q.Challenge != emptyChallenge {
			return zero, ErrBindingMismatch
		}
		for _, dir := range []string{anchorDir, clockDir} {
			if _, e := os.Lstat(dir); !os.IsNotExist(e) {
				return zero, ErrFloorInvalid
			}
		}
	case "advance":
		if q.Anchor == empty || q.Clock == empty || q.Challenge != emptyChallenge {
			return zero, ErrBindingMismatch
		}
	case "readback":
		ch := q.Challenge
		if q.Anchor == empty || q.Clock == empty || ch.PriorPin != q.Anchor || ch.Scope != cfg.Scope || ch.SourceRevision != q.Source.Generation || ch.SourceCheckpoint != q.Source.Checkpoint || ch.Nonce == empty {
			return zero, ErrBindingMismatch
		}
	default:
		return zero, ErrInvalidAuthority
	}
	var e error
	var clockHead retentionDurableClockHead
	var clock *retentionDurableClock
	var anchor *retentionAnchor
	var head retentionAnchorHead
	if q.Op != "provision" {
		anchor, head, e = openRetentionAnchor(ctx, anchorDir, cfg, anchorKey, q.Anchor)
		if e != nil {
			return zero, e
		}
		b := head.Body
		f := q.Source
		if f.Generation < b.SourceRevision || (f.Generation == b.SourceRevision && f.Checkpoint != b.SourceCheckpoint) || (f.Generation > b.SourceRevision && f.Generation-b.SourceRevision != 1) || (q.Op == "readback" && f.Generation != b.SourceRevision) {
			return zero, ErrFloorInvalid
		}
		clock, e = openRetentionDurableClock(ctx, clockDir, cfg, clockKey, q.Clock)
		if e != nil {
			return zero, e
		}
		clockHead.Pin = q.Clock
	}
	// A clock update precedes the anchor update. A lost response or partial
	// durable write leaves the externally retained pair stale, never accepted.
	provider := func(c context.Context, ch retentionClockChallenge) (retentionClockSample, error) {
		var e error
		if clock == nil {
			clock, clockHead, e = provisionRetentionDurableClock(c, clockDir, cfg, clockKey, q.Source, ch, timeSource)
		} else {
			clockHead, e = clock.advance(c, clockHead.Pin, q.Source, ch, timeSource)
		}
		if e != nil {
			return retentionClockSample{}, e
		}
		return clockHead.Sample, nil
	}
	switch q.Op {
	case "provision":
		_, head, e = provisionRetentionAnchor(ctx, anchorDir, cfg, anchorKey, q.Source, provider)
	case "advance":
		head, e = anchor.advance(ctx, q.Anchor, q.Source, provider)
	case "readback":
		r, err := anchor.freshReadback(ctx, q.Challenge, provider)
		if err != nil {
			return zero, err
		}
		if _, err = verifyRetentionFreshReadback(cfg, q.Source, q.Anchor, q.Challenge, r); err != nil {
			return zero, err
		}
		return retentionIndependentReply{Anchor: q.Anchor, Clock: clockHead.Pin, ClockRecord: clockHead.Record, Record: head.Record, Readback: r}, nil
	}
	if e != nil || clockHead.Pin == empty || head.Pin == empty {
		return zero, ErrFloorInvalid
	}
	return retentionIndependentReply{Anchor: head.Pin, Clock: clockHead.Pin, ClockRecord: clockHead.Record, Record: head.Record}, nil
}
