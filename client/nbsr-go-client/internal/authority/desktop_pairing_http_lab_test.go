//go:build roadmap_fixture

package authority

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRoadmapDesktopHTTPPairingTransport(t *testing.T) {
	f, gate, cfg, _ := desktopControllerFixture(t)
	s := newHTTP2TLSServer(t, desktopLabPairingHandler(gate, f.runtime))
	s.TLS.ClientAuth = tls.VerifyClientCertIfGiven
	s.TLS.ClientCAs = gate.clientCAPool()
	s.TLS.Time = cfg.Provider.TLSConfig.Time
	s.StartTLS()
	defer s.Close()
	cfg.Provider.Endpoint = s.URL
	cfg.Provider.TLSConfig = testTLSConfig(t, s)
	cfg.Provider.TLSConfig.Time = s.TLS.Time
	x, err := newDesktopLabHTTPExchange(cfg.Provider)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Close()
	c, err := newDesktopEnrollmentController(cfg, gate.clientCAPool(), x)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pending, err := c.RequestAccess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = c.CompleteEnrollment(t.Context()); !errors.Is(err, ErrBootstrapUnauthorized) {
		t.Fatal("unapproved request", err)
	}
	if err = gate.approve(pending.Code, pending.Fingerprint); err != nil {
		t.Fatal(err)
	}
	r, d, err := c.CompleteEnrollment(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if d.ID != f.request.Device.ID || r.Ready() || f.enrollment.calls.Load() != 1 {
		t.Fatal("wrong identity or early readiness")
	}
	if _, _, err = c.CompleteEnrollment(t.Context()); err == nil {
		t.Fatal("replayed enrollment")
	}
	invalid := cfg.Provider
	invalid.Endpoint = "https://example.invalid:443"
	if _, err = newDesktopLabHTTPExchange(invalid); err == nil {
		t.Fatal("non-loopback endpoint accepted")
	}
	invalid = cfg.Provider
	invalid.TLSConfig = invalid.TLSConfig.Clone()
	invalid.TLSConfig.InsecureSkipVerify = true
	if _, err = newDesktopLabHTTPExchange(invalid); err == nil {
		t.Fatal("unverified endpoint accepted")
	}
	// No network listener is needed to check handler boundaries.
	for _, addr := range []string{"192.0.2.1:12345", "127.0.0.1:12345"} {
		req, err := http.NewRequest(http.MethodPost, "https://localhost"+desktopLabSubmitPath, strings.NewReader("invalid"))
		if err != nil {
			t.Fatal(err)
		}
		req.RemoteAddr = addr
		req.Header.Set("Content-Type", desktopLabPairingContentType)
		// Even a loopback request without TLS 1.3 / h2 is denied.
		w := httptest.NewRecorder()
		desktopLabPairingHandler(gate, f.runtime).ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Fatal("untrusted pairing request", addr, w.Code)
		}
	}
}
