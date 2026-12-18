//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && roadmap_restart_lab

package authority

import (
	"crypto/ed25519"
	"testing"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapDockerRegisteredGrantRestart(t *testing.T) {
	roadmapEnrollment(t, func(t *testing.T, now uint64, a []byte, issued [32]byte,
		issuer ed25519.PublicKey, proof ed25519.PrivateKey, b []byte, controlProof ed25519.PrivateKey) {
		wirepeer.RunRoadmapEnrolledRestartLab(t, now, a, issued, issuer, proof, b, controlProof)
		t.Logf("NBSR_DOCKER_ENROLLED_RESTART same_grant=%x", issued)
	})
}

func TestStage11RestartLabWorker(t *testing.T) {
	wirepeer.RoadmapRestartLabWorker(t)
}
