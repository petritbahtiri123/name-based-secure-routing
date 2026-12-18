//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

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
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapSignedStartupWithQUIC(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	wirepeer.RunRoadmapSignedLocalGateway(t, ctx, t.TempDir(),
		func(addr, origin netip.AddrPort, a, b [32]byte, bind wirepeer.RoadmapLocalGatewayBinder, check func(bool, bool)) {
			cfg := processTestStartupConfig()
			cfg.gateway, cfg.origin = addr, origin
			if cfg.proxy == addr || cfg.proxy == origin {
				cfg.proxy = netip.MustParseAddrPort("127.0.0.1:18083")
			}
			key, secret, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			signer := localOperatorSigner{config: cfg, key: [32]byte(key), signer: secret}
			root := idempotencyTestRoot(t)
			authority := singleScopeFloorFile{path: filepath.Join(root, "authority.json"),
				sourceOperator: cfg.sourceOperator, profile: cfg.profile}
			floor := authority
			floor.path = filepath.Join(root, "retained.json")
			first, err := newLocalGrantPolicy([][32]byte{a, b})
			if err != nil {
				t.Fatal(err)
			}
			next, err := newLocalGrantPolicy([][32]byte{b})
			if err != nil {
				t.Fatal(err)
			}
			if err = signer.provision(ctx, authority, first.checkpoint()); err != nil {
				t.Fatal(err)
			}
			state, err := os.ReadFile(authority.path)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(floor.path, state, 0600); err != nil {
				t.Fatal(err)
			}
			clock := func() uint64 { return uint64(time.Now().Unix()) }
			bindCount := 0
			start := func(policy localGrantPolicy) (*localGatewayInstance, error) {
				return startPolicyLocalGateway(ctx, cfg, floor, [32]byte(key),
					func(ctx context.Context, binding, challenge [32]byte) ([]byte, []byte, error) {
						return signer.issue(ctx, authority, binding, challenge, clock())
					}, clock, policy,
					func(addr netip.AddrPort, permit func([32]byte) bool) (localStartupCloser, error) {
						bindCount++
						return bind(addr, permit)
					})
			}
			closed := func() {
				t.Helper()
				sock, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
				if err != nil {
					t.Fatal("gateway port not released:", err)
				}
				_ = sock.Close()
			}
			current, err := start(first)
			if err != nil {
				t.Fatal(err)
			}
			defer current.Close()
			check(true, true)
			if err := current.Close(); err != nil {
				t.Fatal(err)
			}
			closed()
			if err := signer.advance(ctx, authority, next.checkpoint()); err != nil {
				t.Fatal(err)
			}
			if rejected, err := start(first); !errors.Is(err, ErrInvalidAuthority) || rejected != nil || bindCount != 1 {
				t.Fatalf("stale policy did not fail closed: %v", err)
			}
			closed()
			current, err = start(next)
			if err != nil {
				t.Fatal(err)
			}
			defer current.Close()
			check(false, true)
			if err := current.Close(); err != nil {
				t.Fatal(err)
			}
			closed()
			kept, err := floor.Load(ctx, cfg.sourceOperator, cfg.profile)
			if err != nil || kept.Generation != 2 || kept.Checkpoint != next.checkpoint() {
				t.Fatalf("second generation not retained: %v", err)
			}
			t.Log("NBSR_LOCAL_SIGNED_QUIC before=1,1 after=0,1 stale=no_bind cleanup=confirmed")
		})
}
