//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package authority

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapDesktopMTLSGrantedApplication(t *testing.T) {
	roadmapEnrollmentWithDesktopBootstrap(t, func(t *testing.T, now uint64, wire []byte, issued [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, _ []byte, _ ed25519.PrivateKey, _ *desktopOperatorLab) {
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		observed, err := wirepeer.RoadmapFixtureApplication(ctx, t.TempDir(), now, wire, issued, issuer, proof)
		if err != nil || observed != issued {
			t.Fatalf("mTLS joined admission: %v", err)
		}
		t.Log("mTLS approved enrolled device's exact signed grant reached synthetic origin")
	})
}

func TestRoadmapDesktopMTLSSelectiveRevocation(t *testing.T) {
	roadmapEnrollmentWithDesktopBootstrap(t, func(t *testing.T, now uint64, wire []byte, issued [32]byte, issuer ed25519.PublicKey, proof ed25519.PrivateKey, bWire []byte, bProof ed25519.PrivateKey, operator *desktopOperatorLab) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		observed, err := wirepeer.RoadmapFixtureSelectiveWithOperator(ctx, t.TempDir(), now, wire, bWire, issued, issuer, proof, bProof, "0", func(_ context.Context, target [32]byte, aHits, bHits int32) error {
			if target != issued || aHits != 1 || bHits != 1 {
				return ErrBindingMismatch
			}
			if _, err := operator.dispatch([]string{"revoke", "C"}); err != nil {
				return err
			}
			if !operator.pendingRevocation(target) || operator.state.Phase == desktopPolicyRevoked {
				return ErrBindingMismatch
			}
			return nil
		})
		if err != nil || observed.Target != issued || observed.ARequests != 1 || observed.BRequests != 2 {
			t.Fatalf("mTLS joined selective revocation: %v", err)
		}
		wrong := observed.Target
		wrong[0] ^= 1
		if err = operator.confirmRevocation(wrong); err == nil {
			t.Fatal("foreign gateway receipt accepted")
		}
		if err = operator.confirmRevocation(observed.Target); err != nil {
			t.Fatal("gateway receipt", err)
		}
		if status, err := operator.dispatch([]string{"status"}); err != nil || status != "C revoked; gateway acknowledged." {
			t.Fatal("missing confirmed status", err)
		}
		t.Log("operator command denied new authority grants and exact gateway receipt confirmed active transport stopped; control sibling unchanged")
	})
}
