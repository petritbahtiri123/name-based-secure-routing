package authority

import (
	"errors"
	"net/netip"
	"testing"
)

func TestLocalStartupBinding(t *testing.T) {
	config := localStartupConfig{
		installation: [32]byte{1}, configDigest: [32]byte{2},
		sourceOperator: "operator", profile: "private-app",
		gateway: netip.MustParseAddrPort("127.0.0.1:18080"),
		proxy:   netip.MustParseAddrPort("127.0.0.1:18081"),
		origin:  netip.MustParseAddrPort("127.0.0.1:18082"),
	}
	binding, err := config.binding()
	if err != nil || binding == ([32]byte{}) {
		t.Fatalf("missing binding: %v", err)
	}
	repeat, err := config.binding()
	if err != nil || repeat != binding {
		t.Fatal("unstable binding")
	}
	for name, change := range map[string]func(*localStartupConfig){
		"other installation":  func(c *localStartupConfig) { c.installation[0]++ },
		"other configuration": func(c *localStartupConfig) { c.configDigest[0]++ },
		"other application":   func(c *localStartupConfig) { c.origin = netip.MustParseAddrPort("127.0.0.1:18083") },
		"other operator":      func(c *localStartupConfig) { c.sourceOperator = "operator-b" },
		"other profile":       func(c *localStartupConfig) { c.profile = "private-app-b" },
		"swap roles":          func(c *localStartupConfig) { c.gateway, c.proxy = c.proxy, c.gateway },
	} {
		other := config
		change(&other)
		if got, err := other.binding(); err != nil || got == binding {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*localStartupConfig){
		"wildcard gateway":           func(c *localStartupConfig) { c.gateway = netip.MustParseAddrPort("0.0.0.0:18080") },
		"lan proxy":                  func(c *localStartupConfig) { c.proxy = netip.MustParseAddrPort("192.168.1.1:18081") },
		"non-loopback origin":        func(c *localStartupConfig) { c.origin = netip.MustParseAddrPort("192.0.2.1:18082") },
		"mapped origin":              func(c *localStartupConfig) { c.origin = netip.MustParseAddrPort("[::ffff:127.0.0.1]:18082") },
		"port zero":                  func(c *localStartupConfig) { c.origin = netip.MustParseAddrPort("127.0.0.1:0") },
		"proxy loops back to origin": func(c *localStartupConfig) { c.proxy = c.origin },
		"missing installation":       func(c *localStartupConfig) { c.installation = [32]byte{} },
		"missing config":             func(c *localStartupConfig) { c.configDigest = [32]byte{} },
	} {
		other := config
		change(&other)
		if got, err := other.binding(); !errors.Is(err, ErrInvalidAuthority) || got != ([32]byte{}) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	first, err := config.expectation([32]byte{3})
	if err != nil || first.binding != binding || first.challenge == ([32]byte{}) {
		t.Fatalf("first boot: %v", err)
	}
	second, err := config.expectation([32]byte{3})
	if err != nil || second.binding != binding || second.challenge == first.challenge {
		t.Fatalf("second boot: %v", err)
	}
}
