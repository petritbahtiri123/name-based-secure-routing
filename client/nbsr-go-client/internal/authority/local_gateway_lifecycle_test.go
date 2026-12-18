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

func TestLocalStartupOwnsSocketAndClosesOnStop(t *testing.T) {
	addr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	bound := addr.LocalAddr().(*net.UDPAddr).AddrPort()
	if err := addr.Close(); err != nil {
		t.Fatal(err)
	}
	config := processTestStartupConfig()
	config.gateway = bound
	ctx := context.Background()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := localOperatorSigner{config: config, key: [32]byte(pub), signer: private}
	source := singleScopeFloorFile{path: filepath.Join(idempotencyTestRoot(t), "authority.json"),
		sourceOperator: config.sourceOperator, profile: config.profile}
	if err := signer.provision(ctx, source, CheckpointDigest{1}); err != nil {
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
	exchanges := 0
	var previous [32]byte
	damaged := false
	exchange := func(ctx context.Context, binding, challenge [32]byte) ([]byte, []byte, error) {
		exchanges++
		if challenge == ([32]byte{}) || challenge == previous {
			t.Fatal("missing fresh challenge")
		}
		previous = challenge
		fresh, stable, err := signer.issue(ctx, source, binding, challenge, 101)
		if damaged && err == nil {
			fresh[0] ^= 1
		}
		return fresh, stable, err
	}
	count := 0
	bind := func(addr netip.AddrPort) (localStartupCloser, error) {
		count++
		if addr != bound {
			t.Fatal("changed endpoint")
		}
		return net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	}
	damaged = true
	if session, err := startOwnedLocalGateway(ctx, config, retained, [32]byte(pub), exchange, func() uint64 { return 102 }, bind); !errors.Is(err, ErrInvalidAuthority) || session != nil || count != 0 {
		t.Fatalf("invalid proof attempted startup: %v", err)
	}
	damaged = false
	if result, err := startOwnedLocalGateway(ctx, config, retained, [32]byte(pub),
		func(_ context.Context, _, _ [32]byte) ([]byte, []byte, error) {
			return nil, nil, context.DeadlineExceeded
		},
		func() uint64 { return 102 }, bind); !errors.Is(err, context.DeadlineExceeded) || result != nil || count != 0 {
		t.Fatalf("authority timeout reached socket or escaped: %v", err)
	}
	session, err := startOwnedLocalGateway(ctx, config, retained, [32]byte(pub), exchange, func() uint64 { return 102 }, bind)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	other, err := startOwnedLocalGateway(ctx, config, retained, [32]byte(pub), exchange, func() uint64 { return 102 }, bind)
	if !errors.Is(err, ErrStorageBusy) || other != nil || count != 1 || exchanges != 2 {
		t.Fatalf("second owner reached listener: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bound))
	if err != nil {
		t.Fatalf("owned socket not released: %v", err)
	}
	again.Close()
	if _, err := retained.Load(ctx, config.sourceOperator, config.profile); err != nil {
		t.Fatalf("stop lost retained state: %v", err)
	}
	for _, afterBind := range []uint64{99, 131} {
		now := uint64(102)
		expired, err := startOwnedLocalGateway(ctx, config, retained, [32]byte(pub), exchange, func() uint64 { return now },
			func(addr netip.AddrPort) (localStartupCloser, error) {
				listener, err := bind(addr)
				now = afterBind
				return listener, err
			})
		if !errors.Is(err, ErrNotReady) || expired != nil {
			t.Fatalf("clock changed during bind: %v", err)
		}
		reopened, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bound))
		if err != nil {
			t.Fatalf("failed startup left port bound: %v", err)
		}
		reopened.Close()
	}
}
