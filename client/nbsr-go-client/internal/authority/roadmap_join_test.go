//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package authority

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapEnrollmentGrantReachesApplication(t *testing.T) {
	roadmapEnrollment(t, func(t *testing.T, now uint64, wire []byte, issued [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, _ []byte, _ ed25519.PrivateKey) {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		observed, err := wirepeer.RoadmapFixtureApplication(ctx, t.TempDir(), now, wire, issued, issuer, proof)
		if err != nil || observed != issued {
			t.Fatalf("joined admission failed: %v", err)
		}
		t.Logf("authority/client/gateway grant_sha256=%x; mock_app_requests=1", observed)
	})
}

func TestRoadmapEnrollmentGrantSelectiveRevocation(t *testing.T) {
	roadmapEnrollment(t, func(t *testing.T, now uint64, wire []byte, issued [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, bWire []byte, bProof ed25519.PrivateKey) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		observed, err := wirepeer.RoadmapFixtureSelective(ctx, t.TempDir(), now, wire, bWire, issued, issuer, proof, bProof)
		if err != nil || observed.Target != issued || observed.ARequests != 1 || observed.BRequests != 2 {
			t.Fatalf("joined revocation failed: %v", err)
		}
		t.Logf("joined_revocation grant_sha256=%x decision_id=%x A_initial=1 A_after=0 A_reset=true A_fresh_denied=true B_before=1 B_after=1 B_same_stream=true", observed.Target, observed.Decision)
	})
}
