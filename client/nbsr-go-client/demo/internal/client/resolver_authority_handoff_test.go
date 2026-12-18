package client

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"os"
	"testing"

	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/session"
)

// Test-only handoff from the Python Name Node via the actual Go router.
// Exercise the existing HTTP/2 authority path, not a native gateway override.
func TestResolverMappedAcquireGetsSignedLabGrant(t *testing.T) {
	path := os.Getenv("NBSR_TEST_RESOLVER_ACQUIRE")
	if path == "" {
		t.Skip("requires the resolver-to-router integration harness")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var mapped authority.AcquireRequest
	if err := json.Unmarshal(raw, &mapped); err != nil {
		t.Fatal(err)
	}
	defaults, err := fixture.Start(testfixture.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	request := defaults.AcquireRequest()
	defaults.Close()
	// The local enrolled device/session remains the fixture's, not the resolver's.
	mapped.RequestID, mapped.Device, mapped.Workload = request.RequestID, request.Device, request.Workload
	mapped.DeadlineUnix = request.DeadlineUnix
	mapped.Key.Profile = request.Key.Profile
	mapped.Key.DeviceID, mapped.Key.DeviceGeneration = request.Key.DeviceID, request.Key.DeviceGeneration
	mapped.Key.TSGeneration, mapped.Key.ProofThumbprint = request.Key.TSGeneration, request.Key.ProofThumbprint
	mapped.Key.PolicyGeneration, mapped.Key.AuthorityGeneration = request.Key.PolicyGeneration, request.Key.AuthorityGeneration
	view := session.DestinationRouteView{
		ServiceIdentity: mapped.Intent.ServiceIdentity, ServiceDigest: corestate.ServiceDigest(mapped.Key.ServiceDigest),
		Intent: mapped.Intent, ProofThumbprint: mapped.Key.ProofThumbprint,
	}
	server, err := fixture.Start(testfixture.TempDir(t), fixture.WithRouteInputs(mapped, view))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	// Start generates this fixture's enrolled signer; do not reuse the previous fixture's key reference.
	mapped.Device = server.AcquireRequest().Device
	client, err := NewAuthorityClient(server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	reservation, err := client.AcquireRoute(context.Background(), mapped)
	if err != nil {
		t.Fatal(err)
	}
	if reservation.TSGeneration() != mapped.Key.TSGeneration || reservation.RouteGrantDigest() == (authority.RouteGrantDigest{}) {
		t.Fatal("missing grant or proof binding")
	}
	if got := server.LastTLS(); got.Version != tls.VersionTLS13 || got.NegotiatedProtocol != "h2" {
		t.Fatal("grant did not arrive through TLS 1.3 / HTTP/2")
	}
	snapshot, err := client.Manager().CaptureGeneration()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Manager().ValidateForNewWork(reservation, snapshot, server.NowUnix()); err != nil {
		t.Fatal(err)
	}
	if err := client.Manager().Release(reservation); err != nil {
		t.Fatal(err)
	}
}
