package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
)

// This object belongs to the operator process. The gateway must only receive
// the public pin and signed results, never this signer or its private key.
type localOperatorSigner struct {
	config localStartupConfig
	key    [32]byte
	signer crypto.Signer
}

func (s localOperatorSigner) boundKey() ([32]byte, error) {
	binding, err := s.config.binding()
	if err != nil || isNilDependency(s.signer) || s.key == ([32]byte{}) {
		return [32]byte{}, ErrInvalidAuthority
	}
	pub, ok := s.signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(pub, s.key[:]) {
		return [32]byte{}, ErrInvalidAuthority
	}
	return binding, nil
}

func (s localOperatorSigner) seal(message []byte) ([]byte, error) {
	sig, err := s.signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(s.key[:], message, sig) {
		return nil, ErrInvalidAuthority
	}
	return append(message, sig...), nil
}

// Initial provisioning is explicit and never part of startup or recovery.
// The path must be private, out of the gateway restore directory, and owned
// by the operator. The same lock serializes provisioning and floor updates.
func (s localOperatorSigner) provision(ctx context.Context, store singleScopeFloorFile, checkpoint CheckpointDigest) (result error) {
	binding, err := s.boundKey()
	if ctx == nil || err != nil || checkpoint == (CheckpointDigest{}) ||
		store.sourceOperator != s.config.sourceOperator || store.profile != s.config.profile {
		return ErrInvalidAuthority
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := validateIdempotencyStorePath(store.path)
	if err != nil {
		return err
	}
	lockPath, err := validateIdempotencyStorePath(path + ".lock")
	if err != nil {
		return err
	}
	lock, err := acquireIdempotencyFileLock(lockPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := lock.Close(); result == nil {
			result = err
		}
	}()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return ErrFloorInvalid
	}
	return s.writeCheckpoint(ctx, path, binding, store, 1, checkpoint)
}

// Advance is for an already authorized operator decision. It does not
// decide revocation policy or accept a caller-supplied generation.
func (s localOperatorSigner) advance(ctx context.Context, store singleScopeFloorFile, next CheckpointDigest) error {
	binding, err := s.boundKey()
	if ctx == nil || err != nil || next == (CheckpointDigest{}) ||
		store.sourceOperator != s.config.sourceOperator || store.profile != s.config.profile {
		return ErrInvalidAuthority
	}
	return store.withFloor(ctx, func(path string, floor SignedGenerationFloor) error {
		if !validLocalCheckpoint(localStartupExpectation{binding: binding, key: s.key}, floor.Generation, floor.Checkpoint, floor.SignedEvidence) ||
			floor.Generation >= ^AuthorityGeneration(0)-1 || next == floor.Checkpoint {
			return ErrFloorInvalid
		}
		return s.writeCheckpoint(ctx, path, binding, store, floor.Generation+1, next)
	})
}

func (s localOperatorSigner) writeCheckpoint(ctx context.Context, path string, binding [32]byte, store singleScopeFloorFile, generation AuthorityGeneration, checkpoint CheckpointDigest) error {
	msg := append([]byte(localCheckpointDomain), binding[:]...)
	msg = append(msg, checkpoint[:]...)
	stable, err := s.seal(binary.BigEndian.AppendUint64(msg, uint64(generation)))
	if err != nil {
		return err
	}
	wire, err := json.Marshal(SignedGenerationFloor{SourceOperator: store.sourceOperator, Profile: store.profile,
		Generation: generation, Checkpoint: checkpoint, SignedEvidence: stable})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return writeIdempotencySnapshot(path, wire)
}

// Issue a short-lived response only for the pinned configuration and a
// currently retained, operator-signed checkpoint. Callers do not choose
// the generation or checkpoint to be signed. The transport boundary that
// carries the challenge/result is intentionally outside this function.
func (s localOperatorSigner) issue(ctx context.Context, store singleScopeFloorFile, requestedBinding, challenge [32]byte, now uint64) ([]byte, []byte, error) {
	binding, err := s.boundKey()
	if ctx == nil || err != nil || binding != requestedBinding || challenge == ([32]byte{}) ||
		now == 0 || now > maxUnixTime-localStartupMaxLifetime ||
		store.sourceOperator != s.config.sourceOperator || store.profile != s.config.profile {
		return nil, nil, ErrInvalidAuthority
	}
	var fresh, stable []byte
	err = store.withFloor(ctx, func(_ string, floor SignedGenerationFloor) error {
		if !validLocalCheckpoint(localStartupExpectation{binding: binding, key: s.key}, floor.Generation, floor.Checkpoint, floor.SignedEvidence) {
			return ErrFloorInvalid
		}
		m := append([]byte(localStartupDomain), binding[:]...)
		m = append(m, challenge[:]...)
		m = append(m, floor.Checkpoint[:]...)
		m = binary.BigEndian.AppendUint64(m, uint64(floor.Generation))
		m = binary.BigEndian.AppendUint64(m, now)
		m = binary.BigEndian.AppendUint64(m, now+localStartupMaxLifetime)
		proof, err := s.seal(m)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		fresh, stable = proof, floor.SignedEvidence
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return fresh, stable, nil
}
