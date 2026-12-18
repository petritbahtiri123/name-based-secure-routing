package authority

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
)

type localStartupCloser interface{ Close() error }

// One process owns the listener until stop completes. This wraps a future
// local ingress implementation; it does not provide a RouteGrant data path.
type localGatewayInstance struct {
	mu        sync.Mutex
	listener  localStartupCloser
	ownership *idempotencyFileLock
}

func startOwnedLocalGateway(ctx context.Context, config localStartupConfig, floor singleScopeFloorFile,
	operatorKey [32]byte, exchange func(context.Context, [32]byte, [32]byte) ([]byte, []byte, error), now func() uint64,
	bind func(netip.AddrPort) (localStartupCloser, error),
) (*localGatewayInstance, error) {
	return startOwnedLocalGatewayChecked(ctx, config, floor, operatorKey, exchange, now, nil, bind)
}

func startOwnedLocalGatewayChecked(ctx context.Context, config localStartupConfig, floor singleScopeFloorFile,
	operatorKey [32]byte, exchange func(context.Context, [32]byte, [32]byte) ([]byte, []byte, error), now func() uint64,
	required *CheckpointDigest, bind func(netip.AddrPort) (localStartupCloser, error),
) (instance *localGatewayInstance, result error) {
	expected, err := config.expectation(operatorKey)
	if ctx == nil || err != nil || bind == nil || now == nil || exchange == nil ||
		floor.sourceOperator != config.sourceOperator || floor.profile != config.profile {
		return nil, ErrInvalidAuthority
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path, err := validateIdempotencyStorePath(floor.path + ".gateway.lock")
	if err != nil {
		return nil, err
	}
	lock, err := acquireIdempotencyFileLock(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if instance == nil {
			result = errors.Join(result, lock.Close())
		}
	}()
	// The owner generates a new challenge for each start, only after the
	// instance lock is held. A process exchange must honor ctx cancellation.
	query, cancel := context.WithTimeout(ctx, 5*time.Second)
	fresh, stable, err := exchange(query, expected.binding, expected.challenge)
	queryErr := query.Err()
	cancel()
	if err != nil || queryErr != nil {
		return nil, errors.Join(ErrNotReady, err, queryErr)
	}
	decision, err := authorizeLocalStartupChecked(ctx, floor, expected, fresh, stable, now, required, nil)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	listener, err := bind(config.gateway)
	if isNilDependency(listener) {
		if err != nil {
			return nil, err
		}
		return nil, ErrNotReady
	}
	owned := &localGatewayInstance{listener: listener, ownership: lock}
	published := now()
	if err == nil && ctx.Err() == nil && published >= decision.issued && published < decision.expires {
		return owned, nil
	}
	// A failed bind/expired ready path is never returned as a usable instance.
	// If closing fails, retain ownership in the returned cleanup handle.
	if closeErr := listener.Close(); closeErr != nil {
		return owned, errors.Join(ErrNotReady, err, ctx.Err(), closeErr)
	}
	return nil, errors.Join(ErrNotReady, err, ctx.Err())
}

func (g *localGatewayInstance) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.listener != nil {
		if err := g.listener.Close(); err != nil {
			return err
		}
		g.listener = nil
	}
	if g.ownership != nil {
		err := g.ownership.Close()
		g.ownership = nil
		return err
	}
	return nil
}
