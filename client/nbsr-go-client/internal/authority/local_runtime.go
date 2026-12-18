package authority

import (
	"context"
	"io"
	"net/netip"
	"os/exec"
	"time"
)

// LocalRuntimeInstallation is supplied by the owner and bound into the
// signed startup decision. Policy material is separate from the installation
// binding so the authority can remove access without changing endpoints.
type LocalRuntimeInstallation struct {
	Installation, ConfigDigest, AuthorityKey [32]byte
	SourceOperator                           string
	Gateway, Proxy, Origin                   netip.AddrPort
	RetainedStatePath                        string
}

func StartLocalRuntime(ctx context.Context, install LocalRuntimeInstallation, permits [][32]byte,
	signer func(context.Context) *exec.Cmd,
	bind func(netip.AddrPort, func([32]byte) bool) (io.Closer, error),
) (io.Closer, error) {
	if signer == nil || bind == nil {
		return nil, ErrInvalidAuthority
	}
	policy, err := newLocalGrantPolicy(permits)
	if err != nil {
		return nil, err
	}
	scope := localStartupConfig{installation: install.Installation, configDigest: install.ConfigDigest,
		sourceOperator: install.SourceOperator, profile: "private-app",
		gateway: install.Gateway, proxy: install.Proxy, origin: install.Origin}
	floor := singleScopeFloorFile{path: install.RetainedStatePath, sourceOperator: scope.sourceOperator, profile: scope.profile}
	instance, err := startPolicyLocalGateway(ctx, scope, floor, install.AuthorityKey,
		func(ctx context.Context, binding, challenge [32]byte) ([]byte, []byte, error) {
			return exchangeOwnedLocalStartup(ctx, signer, binding, challenge)
		}, func() uint64 { return uint64(time.Now().Unix()) }, policy,
		func(addr netip.AddrPort, permit func([32]byte) bool) (localStartupCloser, error) {
			return bind(addr, permit)
		})
	if instance == nil {
		return nil, err
	}
	return instance, err
}
