package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/netip"
)

// The signed checkpoint commits to the complete local admission set. An empty
// set explicitly denies every grant. An absent/unparsed policy is not empty.
type localGrantPolicy struct {
	valid  bool
	count  uint8
	grants [2][32]byte
}

func newLocalGrantPolicy(grants [][32]byte) (localGrantPolicy, error) {
	if len(grants) > 2 {
		return localGrantPolicy{}, ErrInvalidAuthority
	}
	p := localGrantPolicy{valid: true, count: uint8(len(grants))}
	for i, grant := range grants {
		if grant == ([32]byte{}) || (i > 0 && grant == p.grants[0]) {
			return localGrantPolicy{}, ErrInvalidAuthority
		}
		p.grants[i] = grant
	}
	if p.count == 2 && bytes.Compare(p.grants[1][:], p.grants[0][:]) < 0 {
		p.grants[0], p.grants[1] = p.grants[1], p.grants[0]
	}
	return p, nil
}

func (p localGrantPolicy) checkpoint() CheckpointDigest {
	message := append([]byte("NBSR-LOCAL-GRANT-SET-v1\x00"), p.count)
	for i := range int(p.count) {
		message = append(message, p.grants[i][:]...)
	}
	return CheckpointDigest(sha256.Sum256(message))
}

func (p localGrantPolicy) permits(grant [32]byte) bool {
	if p.valid {
		for i := range int(p.count) {
			if p.grants[i] == grant {
				return true
			}
		}
	}
	return false
}

// The binder receives only an immutable, authenticated admission predicate;
// startup credentials and the authority's signing key never reach it.
func startPolicyLocalGateway(ctx context.Context, config localStartupConfig, floor singleScopeFloorFile,
	operatorKey [32]byte, exchange func(context.Context, [32]byte, [32]byte) ([]byte, []byte, error), now func() uint64,
	policy localGrantPolicy, bind func(netip.AddrPort, func([32]byte) bool) (localStartupCloser, error),
) (*localGatewayInstance, error) {
	if !policy.valid || bind == nil {
		return nil, ErrInvalidAuthority
	}
	checkpoint := policy.checkpoint()
	return startOwnedLocalGatewayChecked(ctx, config, floor, operatorKey, exchange, now, &checkpoint,
		func(addr netip.AddrPort) (localStartupCloser, error) { return bind(addr, policy.permits) })
}
