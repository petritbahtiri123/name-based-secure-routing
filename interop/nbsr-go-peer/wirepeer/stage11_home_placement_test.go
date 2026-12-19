//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import "testing"

func TestSelectiveHomePlacement(t *testing.T) {
	if p, err := selectiveHomePlacement("", "", "", ""); err != nil || p.bind != containerA+":0" || p.dial != containerA || p.origin != synthetic {
		t.Fatalf("default %+v %v", p, err)
	}
	const listen = "10.77.10.11:44333"
	const dial = "10.78.20.12:44333"
	const origin = "127.0.0.1:19081"
	if p, e := selectiveHomePlacement("private-dnat", listen, dial, origin); e != nil || p.bind != listen || p.dial != "10.78.20.12" || p.origin != origin {
		t.Fatalf("explicit %+v %v", p, e)
	}
	for _, c := range [][4]string{
		{"", listen, dial, origin}, {"private-dnat", "0.0.0.0:44333", dial, origin},
		{"private-dnat", listen, "192.0.2.5:44333", origin}, {"private-dnat", listen, "10.78.20.12:44444", origin},
		{"private-dnat", listen, dial, "10.77.10.11:19081"}, {"private-dnat", listen, dial, "127.0.0.1:0"},
		{"private-dnat", listen, listen, origin},
	} {
		if _, err := selectiveHomePlacement(c[0], c[1], c[2], c[3]); err == nil {
			t.Fatalf("accepted %q", c)
		}
	}
}
func TestSelectiveHomeRevocationTarget(t *testing.T) {
	for _, c := range []struct {
		mode, target, want string
		good               bool
	}{
		{"", "", "A", true}, {"private-dnat", "", "A", true},
		{"private-dnat", "A", "A", true}, {"private-dnat", "B", "B", true},
		{"", "B", "", false}, {"private-dnat", "C", "", false},
	} {
		got, err := selectiveRevocationTarget(c.mode, c.target)
		if (err == nil) != c.good || got != c.want {
			t.Fatalf("%+v: %q, %v", c, got, err)
		}
	}
}
