//go:build roadmap_fixture

package client

import (
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"testing"
)

func TestDesktopControlAuthorityUnavailableNeverClaimsCurrentAccess(t *testing.T) {
	s, err := NewDesktopControlSession(testfixture.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p, err := s.Pair(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Operator([]string{"approve", "C", p.Code, p.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(t.Context()); err != nil || got != "policy_denied" {
		t.Fatal(got, err)
	}
	if _, err = s.Operator([]string{"grant", "C", "nbsr-demo-service-a-v1"}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Check(t.Context()); err != nil || got != "grant_verified" {
		t.Fatal(got, err)
	}
	// A deliberate authority outage after a valid reservation must not be
	// displayed as a new successful operator/UI check. Existing protocol grant
	// TTLs are unchanged; this GUI check specifically requests fresh evidence.
	s.server.Close()
	if got, err := s.Check(t.Context()); err == nil || got != "unverified" {
		t.Fatal("stale positive check", got, err)
	}
	if s.runtime.Ready() {
		t.Fatal("unavailable authority left runtime ready")
	}
}
