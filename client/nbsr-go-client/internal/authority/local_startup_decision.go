package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
)

// This domain is for the loopback-only operator startup profile. It is not
// an ACP artifact, RouteGrant, or permission to reach the application.
const localStartupDomain = "NBSR-LOCAL-OPERATOR-START-v1\x00"
const localStartupMaxLifetime = 30

type localStartupExpectation struct {
	binding, challenge, key [32]byte
	minimum                 AuthorityGeneration
	floorCheckpoint         CheckpointDigest
}

type localStartupDecision struct {
	generation      AuthorityGeneration
	checkpoint      CheckpointDigest
	issued, expires uint64
}

// The caller must derive binding from the validated, exact deployment
// configuration and pinned installation identity, generate a fresh challenge,
// and load the floor from separate operator-owned state. This routine does
// not provision trust, persist state, or authorize a listener by itself.
func verifyLocalStartupDecision(expected localStartupExpectation, signed []byte, now uint64) (localStartupDecision, error) {
	const messageSize = len(localStartupDomain) + 3*32 + 3*8
	if len(signed) != messageSize+ed25519.SignatureSize || !validUnixTime(now) ||
		expected.binding == ([32]byte{}) || expected.challenge == ([32]byte{}) || expected.key == ([32]byte{}) ||
		expected.minimum == 0 || expected.minimum == ^AuthorityGeneration(0) || expected.floorCheckpoint == (CheckpointDigest{}) {
		return localStartupDecision{}, ErrInvalidAuthority
	}
	message := signed[:messageSize]
	fields := message[len(localStartupDomain):]
	if !bytes.HasPrefix(message, []byte(localStartupDomain)) ||
		!bytes.Equal(fields[:32], expected.binding[:]) ||
		!bytes.Equal(fields[32:64], expected.challenge[:]) ||
		!ed25519.Verify(expected.key[:], message, signed[messageSize:]) {
		return localStartupDecision{}, ErrInvalidAuthority
	}
	checkpoint := CheckpointDigest(fields[64:96])
	generation := AuthorityGeneration(binary.BigEndian.Uint64(fields[96:104]))
	issued := binary.BigEndian.Uint64(fields[104:112])
	expires := binary.BigEndian.Uint64(fields[112:120])
	if generation < expected.minimum || generation == ^AuthorityGeneration(0) || checkpoint == (CheckpointDigest{}) ||
		(generation == expected.minimum && checkpoint != expected.floorCheckpoint) ||
		issued == 0 || !validUnixTime(expires) || issued > now || expires <= now || expires-issued > localStartupMaxLifetime {
		return localStartupDecision{}, ErrInvalidAuthority
	}
	return localStartupDecision{generation: generation, checkpoint: checkpoint, issued: issued, expires: expires}, nil
}

const localCheckpointDomain = "NBSR-LOCAL-OPERATOR-CHECKPOINT-v1\x00"

// authorizeLocalStartup checks and advances the retained checkpoint in one
// transaction. The authority and its private key live outside the gateway.
// Never hand the fresh decision to the caller if verification, persistence,
// freshness recheck, or lock release fails.
func authorizeLocalStartup(ctx context.Context, store singleScopeFloorFile,
	expected localStartupExpectation, fresh, stable []byte, now func() uint64,
) (localStartupDecision, error) {
	return authorizeLocalStartupChecked(ctx, store, expected, fresh, stable, now, nil, nil)
}

func authorizeLocalStartupChecked(ctx context.Context, store singleScopeFloorFile,
	expected localStartupExpectation, fresh, stable []byte, now func() uint64,
	required *CheckpointDigest, accepts func(CheckpointDigest) bool,
) (localStartupDecision, error) {
	if now == nil || expected.binding == ([32]byte{}) || expected.key == ([32]byte{}) {
		return localStartupDecision{}, ErrInvalidAuthority
	}
	var allowed localStartupDecision
	err := store.withFloor(ctx, func(path string, retained SignedGenerationFloor) error {
		if !validLocalCheckpoint(expected, retained.Generation, retained.Checkpoint, retained.SignedEvidence) {
			return ErrFloorInvalid
		}
		expected.minimum, expected.floorCheckpoint = retained.Generation, retained.Checkpoint
		decision, err := verifyLocalStartupDecision(expected, fresh, now())
		if err != nil || (required != nil && decision.checkpoint != *required) || (accepts != nil && !accepts(decision.checkpoint)) ||
			!validLocalCheckpoint(expected, decision.generation, decision.checkpoint, stable) {
			return ErrInvalidAuthority
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if decision.generation > retained.Generation {
			retained.Generation, retained.Checkpoint = decision.generation, decision.checkpoint
			retained.SignedEvidence = stable
			wire, err := json.Marshal(retained)
			if err != nil {
				return err
			}
			if err := writeIdempotencySnapshot(path, wire); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		allowed = decision
		return nil
	})
	if err != nil {
		return localStartupDecision{}, err
	}
	// Check again after release; reject a clock jump in either direction.
	expected.minimum, expected.floorCheckpoint = allowed.generation, allowed.checkpoint
	checked, err := verifyLocalStartupDecision(expected, fresh, now())
	if err != nil || checked != allowed {
		return localStartupDecision{}, ErrInvalidAuthority
	}
	return allowed, nil
}

func validLocalCheckpoint(expected localStartupExpectation, generation AuthorityGeneration, checkpoint CheckpointDigest, signed []byte) bool {
	const messageSize = len(localCheckpointDomain) + 2*32 + 8
	if len(signed) != messageSize+ed25519.SignatureSize || generation == 0 ||
		generation == ^AuthorityGeneration(0) || checkpoint == (CheckpointDigest{}) {
		return false
	}
	message := signed[:messageSize]
	fields := message[len(localCheckpointDomain):]
	return bytes.HasPrefix(message, []byte(localCheckpointDomain)) &&
		bytes.Equal(fields[:32], expected.binding[:]) && bytes.Equal(fields[32:64], checkpoint[:]) &&
		binary.BigEndian.Uint64(fields[64:72]) == uint64(generation) &&
		ed25519.Verify(expected.key[:], message, signed[messageSize:])
}
