//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"crypto/ed25519"

	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
)

type labDecision struct {
	ID               [16]byte
	Generation, Mode uint64
	Signature        []byte
}

const domain = "NBSR-S11-LOCAL-ROUTE-FIXTURE-v1"

func fixtureDecisionPayload(target [32]byte, now uint64, d labDecision) ([]byte, error) {
	return cbor.Encode(map[uint64]any{0: 1, 1: d.ID[:], 2: []byte(domain), 3: d.Generation, 4: 3,
		5: target[:], 6: d.Mode, 7: now, 10: 5})
}

func verifyFixtureDecision(key ed25519.PublicKey, target [32]byte, now, generation uint64, d labDecision) error {
	raw, err := fixtureDecisionPayload(target, now, d)
	if err != nil || len(key) != 32 || d.ID == ([16]byte{}) || d.Generation <= generation ||
		(d.Mode != 1 && d.Mode != 2) || !ed25519.Verify(key, append([]byte(domain), raw...), d.Signature) {
		return errIngress
	}
	return nil
}
