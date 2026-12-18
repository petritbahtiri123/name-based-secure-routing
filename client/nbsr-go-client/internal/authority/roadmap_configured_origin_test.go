//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package authority

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapConfigSelectsPrivateApplication(t *testing.T) {
	var hits [2]atomic.Int32
	apps := [2]*httptest.Server{}
	targets := [2]netip.AddrPort{}
	for i := range apps {
		apps[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodGet || req.URL.RequestURI() != "/" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			hits[i].Add(1)
			fmt.Fprintf(w, "private-app-%d", i)
		}))
		t.Cleanup(apps[i].Close)
		targets[i] = netip.MustParseAddrPort(apps[i].Listener.Addr().String())
	}
	for i, addr := range targets {
		t.Run(fmt.Sprintf("app-%d", i), func(t *testing.T) {
			config := []byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, addr.Port()))
			before := [2]int32{hits[0].Load(), hits[1].Load()}
			roadmapEnrollment(t, func(t *testing.T, now uint64, grant []byte, issued [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, _ []byte, _ ed25519.PrivateKey) {
				ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
				defer cancel()
				observed, body, err := wirepeer.RoadmapFixtureConfiguredApplication(ctx, t.TempDir(), now, grant, issued, issuer, proof, config, targets[:])
				if err != nil || observed != issued || string(body) != fmt.Sprintf("private-app-%d", i) {
					t.Fatalf("configured application receipt failed: %v", err)
				}
			})
			if hits[i].Load() != before[i]+1 || hits[1-i].Load() != before[1-i] {
				t.Fatal("only the configured origin must receive one request")
			}
		})
	}
	before := [2]int32{hits[0].Load(), hits[1].Load()}
	for _, config := range [][]byte{
		[]byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%d}`, targets[0].Port())),
		[]byte(fmt.Sprintf(`{"host":"localhost","port":%d}`, targets[1].Port())),
		[]byte(fmt.Sprintf(`{"host":"127.0.0.1","host":"127.0.0.1","port":%d}`, targets[1].Port())),
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		_, _, err := wirepeer.RoadmapFixtureConfiguredApplication(ctx, t.TempDir(), 1, nil, [32]byte{}, nil, nil, config, targets[1:])
		cancel()
		if err == nil || err.Error() != "development origin configuration rejected" {
			t.Fatal("expected rejection at origin configuration boundary")
		}
	}
	if hits[0].Load() != before[0] || hits[1].Load() != before[1] {
		t.Fatal("rejected configuration must not reach either origin")
	}
}

// This entry is called only by the single-instance bounded lab action. Both
// candidate mock origins are opened by the test in its networkless container.
func TestRoadmapRunDeclaredApp(t *testing.T) {
	value, ok := os.LookupEnv("NBSR_ROADMAP_LAB_PORT")
	if !ok {
		t.Skip("run through the bounded local operator action")
	}
	selected := -1
	ports := [2]string{"18761", "18762"}
	for i, port := range ports {
		if value == port {
			selected = i
		}
	}
	if selected < 0 {
		t.Fatal("declared fixture selection refused")
	}
	var hits [2]atomic.Int32
	var owned [2]netip.AddrPort
	for i, port := range ports {
		listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
		if err != nil {
			t.Fatal("cannot acquire both isolated fixture endpoints")
		}
		app := &httptest.Server{
			Listener: listener,
			Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != "/" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				hits[i].Add(1)
				fmt.Fprintf(w, "private-app-%d", i)
			})},
		}
		app.Start()
		t.Cleanup(app.Close)
		owned[i] = netip.MustParseAddrPort(listener.Addr().String())
	}
	config := []byte(fmt.Sprintf(`{"host":"127.0.0.1","port":%s}`, value))
	roadmapEnrollment(t, func(t *testing.T, now uint64, grant []byte, issued [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, _ []byte, _ ed25519.PrivateKey) {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		observed, body, err := wirepeer.RoadmapFixtureConfiguredApplication(ctx, t.TempDir(), now, grant, issued, issuer, proof, config, owned[:])
		if err != nil || observed != issued || string(body) != fmt.Sprintf("private-app-%d", selected) {
			t.Fatal("selected app did not produce the expected authorized receipt")
		}
	})
	if hits[selected].Load() != 1 || hits[1-selected].Load() != 0 {
		t.Fatal("configured origin did not receive exactly its own request")
	}
	t.Logf("NBSR_LAB_APP app=%c selected=1 other=0", 'A'+rune(selected))
}
