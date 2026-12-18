package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalGatewayRequiresSignedPolicyAfterRestart(t *testing.T) {
	ctx := t.Context()
	config := processTestStartupConfig()
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	config.gateway = probe.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := localOperatorSigner{config: config, key: [32]byte(pub), signer: private}
	source := singleScopeFloorFile{path: filepath.Join(idempotencyTestRoot(t), "authority.json"),
		sourceOperator: config.sourceOperator, profile: config.profile}
	a, b := [32]byte{1}, [32]byte{2}
	initial, err := newLocalGrantPolicy([][32]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	pruned, err := newLocalGrantPolicy([][32]byte{b})
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.provision(ctx, source, initial.checkpoint()); err != nil {
		t.Fatal(err)
	}
	retained := source
	retained.path = filepath.Join(idempotencyTestRoot(t), "local.json")
	seed, err := os.ReadFile(source.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(retained.path, seed, 0600); err != nil {
		t.Fatal(err)
	}
	exchange := func(ctx context.Context, binding, challenge [32]byte) ([]byte, []byte, error) {
		return signer.issue(ctx, source, binding, challenge, 101)
	}
	binds := 0
	seenA, seenB := false, false
	bind := func(addr netip.AddrPort, permit func([32]byte) bool) (localStartupCloser, error) {
		binds++
		seenA, seenB = permit(a), permit(b)
		return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	}
	now := func() uint64 { return 102 }
	open := func(policy localGrantPolicy) (*localGatewayInstance, error) {
		return startPolicyLocalGateway(ctx, config, retained, [32]byte(pub), exchange, now, policy, bind)
	}
	instance, err := open(initial)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if !seenA || !seenB || binds != 1 {
		t.Fatal("initial grants not installed")
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if err := signer.advance(ctx, source, pruned.checkpoint()); err != nil {
		t.Fatal(err)
	}
	if instance, err := open(initial); !errors.Is(err, ErrInvalidAuthority) || instance != nil || binds != 1 {
		t.Fatalf("stale policy reached binder: %v", err)
	}
	floor, err := retained.Load(ctx, config.sourceOperator, config.profile)
	if err != nil || floor.Generation != 1 {
		t.Fatalf("mismatched input advanced floor: %v", err)
	}
	instance, err = open(pruned)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if seenA || !seenB || binds != 2 {
		t.Fatal("restart reopened revoked grant")
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	floor, err = retained.Load(ctx, config.sourceOperator, config.profile)
	if err != nil || floor.Generation != 2 || floor.Checkpoint != pruned.checkpoint() {
		t.Fatalf("restart did not persist signed generation: %v", err)
	}
	released, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(config.gateway))
	if err != nil {
		t.Fatal(err)
	}
	_ = released.Close()
}

func TestLocalGrantPolicyCanonicalSet(t *testing.T) {
	a, b := [32]byte{1}, [32]byte{2}
	forward, err := newLocalGrantPolicy([][32]byte{a, b})
	if err != nil {
		t.Fatal(err)
	}
	reverse, err := newLocalGrantPolicy([][32]byte{b, a})
	if err != nil || reverse.checkpoint() != forward.checkpoint() {
		t.Fatal("same grant set did not preserve checkpoint")
	}
	empty, err := newLocalGrantPolicy(nil)
	if err != nil || !empty.valid || empty.checkpoint() == forward.checkpoint() || empty.permits(a) || empty.permits([32]byte{}) {
		t.Fatal("empty policy did not deny all")
	}
	for _, list := range [][][32]byte{{a, a}, {{}, b}, {a, b, {3}}} {
		if _, err := newLocalGrantPolicy(list); !errors.Is(err, ErrInvalidAuthority) {
			t.Fatal("invalid grant set accepted")
		}
	}
}
