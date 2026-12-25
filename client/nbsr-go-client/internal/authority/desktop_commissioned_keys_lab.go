//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"crypto/ed25519"
	"path/filepath"
)

// Only public pins cross the provisioning/worker boundary. Role order is fixed.
type commissionedSourcePins [7][32]byte

var commissionedSourceKeyNames = [7]string{"anchor.key", "route.key", "retention-anchor.key", "retention-clock.key", "acp.key", "enrollment.key", "tls.key"}

func provisionCommissionedSourceKeys(dir string) (commissionedSourcePins, error) {
	var pins commissionedSourcePins
	for i, name := range commissionedSourceKeyNames {
		pin, err := NewDesktopLabProtectedKey(filepath.Join(dir, name))
		if err != nil {
			return commissionedSourcePins{}, err
		}
		pins[i] = pin
	}
	return pins, nil
}

func openCommissionedSourceKeys(dir string, pins commissionedSourcePins) ([7]ed25519.PrivateKey, error) {
	var keys [7]ed25519.PrivateKey
	seen := map[[32]byte]bool{}
	for _, pin := range pins {
		if pin == ([32]byte{}) || seen[pin] {
			return keys, ErrInvalidAuthority
		}
		seen[pin] = true
	}
	for i, name := range commissionedSourceKeyNames {
		key, err := OpenDesktopLabProtectedKey(filepath.Join(dir, name), pins[i])
		if err != nil {
			for _, opened := range keys {
				clear(opened)
			}
			return [7]ed25519.PrivateKey{}, err
		}
		keys[i] = key
	}
	return keys, nil
}
