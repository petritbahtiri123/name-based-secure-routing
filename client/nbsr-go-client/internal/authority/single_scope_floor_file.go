package authority

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
)

const singleScopeFloorMaxBytes = 96 * 1024

// singleScopeFloorFile is a local storage component, not a verifier or a
// rollback anchor. Its file must be independently provisioned in a private,
// operator-owned directory excluded from gateway restores. Callers must
// verify the signed evidence and bind it to the deployment before using it.
type singleScopeFloorFile struct {
	path, sourceOperator, profile string
}

var _ GenerationFloorStore = singleScopeFloorFile{}

func (s singleScopeFloorFile) Load(ctx context.Context, operator, profile string) (SignedGenerationFloor, error) {
	if operator != s.sourceOperator || profile != s.profile {
		return SignedGenerationFloor{}, ErrFloorInvalid
	}
	var loaded SignedGenerationFloor
	err := s.withFloor(ctx, func(_ string, current SignedGenerationFloor) error {
		loaded = current
		return nil
	})
	return loaded, err
}

func (s singleScopeFloorFile) StoreHigher(ctx context.Context, candidate SignedGenerationFloor) error {
	candidate, err := copySignedGenerationFloor(candidate, maxMemoryFloorEvidenceBytes)
	if err != nil || candidate.SourceOperator != s.sourceOperator || candidate.Profile != s.profile {
		return ErrFloorInvalid
	}
	return s.withFloor(ctx, func(path string, current SignedGenerationFloor) error {
		if candidate.Generation < current.Generation ||
			(candidate.Generation == current.Generation && !sameSignedGenerationFloor(candidate, current)) {
			return ErrFloorInvalid
		}
		if candidate.Generation == current.Generation {
			return nil
		}
		wire, err := json.Marshal(candidate)
		if err != nil || len(wire) > singleScopeFloorMaxBytes {
			return ErrFloorInvalid
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return writeIdempotencySnapshot(path, wire)
	})
}

func (s singleScopeFloorFile) withFloor(ctx context.Context, use func(string, SignedGenerationFloor) error) (result error) {
	if ctx == nil || !validTextID(s.sourceOperator) || !validTextID(s.profile) {
		return ErrFloorInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	path, err := validateIdempotencyStorePath(s.path)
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
	if err := ctx.Err(); err != nil {
		return err
	}
	// Only an existing, regular file is valid at runtime. Never initialize
	// missing or malformed state in the read/update path.
	if _, err := validateIdempotencyStorePath(path); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return ErrFloorInvalid
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, singleScopeFloorMaxBytes+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(raw) > singleScopeFloorMaxBytes {
		return ErrFloorInvalid
	}
	var current SignedGenerationFloor
	if err := json.Unmarshal(raw, &current); err != nil {
		return ErrFloorInvalid
	}
	canonical, err := json.Marshal(current)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrFloorInvalid
	}
	current, err = copySignedGenerationFloor(current, maxMemoryFloorEvidenceBytes)
	if err != nil || current.SourceOperator != s.sourceOperator || current.Profile != s.profile {
		return ErrFloorInvalid
	}
	return use(path, current)
}
