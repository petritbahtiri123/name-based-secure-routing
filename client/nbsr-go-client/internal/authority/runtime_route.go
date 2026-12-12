package authority

import (
	"context"
	"sync/atomic"
)

// RouteBinding is a readiness check for one verified grant. The session
// manager still owns proof of possession, final admission and stream credit.
type RouteBinding struct {
	runtime    *ClientRuntime
	checkpoint *VerifiedCheckpoint
	grant      VerifiedAuthority
	intent     RouteIntent
	expired    *atomic.Bool
}

// AcquireRoute binds the HTTP result to the checkpoint in force when the
// request started. A refresh, even to the same generation, requires a retry.
func (runtime *ClientRuntime) AcquireRoute(ctx context.Context, verifier *Verifier, request AcquireRequest) (RouteBinding, error) {
	if runtime == nil || ctx == nil || verifier == nil {
		return RouteBinding{}, ErrInvalidAuthority
	}
	runtime.mu.RLock()
	prior := runtime.checkpoint
	ready := runtime.readyLocked()
	runtime.mu.RUnlock()
	if !ready || prior == nil {
		return RouteBinding{}, ErrNotReady
	}
	if request.Key.AuthorityGeneration != prior.Generation() {
		return RouteBinding{}, ErrStaleGeneration
	}
	candidate, err := runtime.Acquire(ctx, cloneACPServerAcquire(request))
	if err != nil {
		return RouteBinding{}, err
	}
	// HTTP authenticates the outer result. As in Manager, the local verified
	// checkpoint supplies the missing digest, never overwriting a supplied one.
	if candidate.Checkpoint == (CheckpointDigest{}) {
		candidate.Checkpoint = prior.Digest()
	}
	binding, err := runtime.bindRoute(ctx, verifier, candidate, request.Key, request.Intent)
	if err != nil {
		return RouteBinding{}, err
	}
	if binding.checkpoint != prior {
		return RouteBinding{}, ErrNotReady
	}
	return binding, nil
}

// bindRoute verifies the signed artifact against the exact checkpoint accepted
// at startup or refresh. Never hold the runtime lock across issuer callbacks.
func (runtime *ClientRuntime) bindRoute(ctx context.Context, verifier *Verifier, candidate ProviderGrant, key AuthorityKey, intent RouteIntent) (RouteBinding, error) {
	if runtime == nil || ctx == nil || verifier == nil {
		return RouteBinding{}, ErrInvalidAuthority
	}
	runtime.mu.RLock()
	if !runtime.readyLocked() || runtime.checkpoint == nil {
		runtime.mu.RUnlock()
		return RouteBinding{}, ErrNotReady
	}
	checkpoint := runtime.checkpoint
	device := runtime.identity
	now := runtime.nowUnix()
	runtime.mu.RUnlock()
	if key.DeviceID != device.ID || key.DeviceGeneration != device.CredentialGeneration {
		return RouteBinding{}, ErrBindingMismatch
	}
	if key.AuthorityGeneration != checkpoint.Generation() {
		return RouteBinding{}, ErrStaleGeneration
	}
	pinned := cloneACPServerAcquire(AcquireRequest{Intent: intent}).Intent
	grant, err := verifier.VerifyRouteGrant(ctx, candidate, VerificationContext{Key: key, Intent: intent, Checkpoint: *checkpoint, NowUnix: now})
	if err != nil {
		return RouteBinding{}, err
	}
	if checkpoint.hasRevoked(grant.GrantDigest()) {
		return RouteBinding{}, ErrRevoked
	}
	bound := RouteBinding{runtime, checkpoint, grant, pinned, new(atomic.Bool)}
	if err := ctx.Err(); err != nil {
		return RouteBinding{}, err
	}
	if !bound.Ready() {
		return RouteBinding{}, ErrNotReady
	}
	return bound, nil
}

func (b RouteBinding) Ready() bool {
	if b.runtime == nil || b.checkpoint == nil {
		return false
	}
	b.runtime.mu.RLock()
	defer b.runtime.mu.RUnlock()
	if b.runtime.checkpoint != b.checkpoint || !b.runtime.readyLocked() {
		return false
	}
	if b.runtime.nowUnix() >= b.grant.ExpiresAt() {
		b.expired.Store(true)
	}
	return !b.expired.Load()
}

func (b RouteBinding) Matches(service string, digest ServiceDigest, intent RouteIntentDigest, port uint16) bool {
	key := b.grant.Key()
	return b.grant.valid() && b.grant.seal.serviceIdentity == service && key.ServiceDigest == digest && key.IntentDigest == intent && key.Transport == "tcp" && key.Port == port
}

// Intent returns a detached snapshot for comparison with the resolved mapping.
func (b RouteBinding) Intent() RouteIntent {
	return cloneACPServerAcquire(AcquireRequest{Intent: b.intent}).Intent
}
