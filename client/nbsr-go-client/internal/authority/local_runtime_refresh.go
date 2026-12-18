package authority

import (
	"context"
	"os/exec"
	"time"
)

// LocalRuntimeDecision is a fresh operator-signed lease over an exact subset
// of the grant digests pinned in the signed installation configuration.
type LocalRuntimeDecision struct {
	Grants  [][32]byte
	Expires time.Time
}

func RefreshLocalRuntime(ctx context.Context, install LocalRuntimeInstallation, pins [][32]byte,
	signer func(context.Context) *exec.Cmd,
) (LocalRuntimeDecision, error) {
	var zero LocalRuntimeDecision
	if ctx == nil || signer == nil {
		return zero, ErrInvalidAuthority
	}
	config := install.localScope()
	floor := singleScopeFloorFile{path: install.RetainedStatePath, sourceOperator: config.sourceOperator, profile: config.profile}
	if _, err := newLocalGrantPolicy(pins); err != nil || len(pins) == 0 {
		return zero, ErrInvalidAuthority
	}
	// Two pinned clients mean at most four canonical policy sets. Recover
	// the exact set committed by the signature, not an unsigned file edit.
	policies := make(map[CheckpointDigest][][32]byte, 1<<len(pins))
	for mask := 0; mask < 1<<len(pins); mask++ {
		set := make([][32]byte, 0, len(pins))
		for j, p := range pins {
			if mask&(1<<j) != 0 {
				set = append(set, p)
			}
		}
		candidate, err := newLocalGrantPolicy(set)
		if err != nil {
			return zero, err
		}
		policies[candidate.checkpoint()] = set
	}
	expected, err := config.expectation(install.AuthorityKey)
	if err != nil {
		return zero, err
	}
	fresh, stable, err := exchangeOwnedLocalStartup(ctx, signer, expected.binding, expected.challenge)
	if err != nil {
		return zero, err
	}
	decision, err := authorizeLocalStartupChecked(ctx, floor, expected, fresh, stable,
		func() uint64 { return uint64(time.Now().Unix()) }, nil,
		func(d CheckpointDigest) bool { _, ok := policies[d]; return ok })
	if err != nil {
		return zero, err
	}
	at := time.Now()
	until := time.Unix(int64(decision.expires), 0).Sub(at)
	if until <= 0 || until > localStartupMaxLifetime*time.Second {
		return zero, ErrNotReady
	}
	return LocalRuntimeDecision{Grants: policies[decision.checkpoint], Expires: at.Add(until)}, nil
}
