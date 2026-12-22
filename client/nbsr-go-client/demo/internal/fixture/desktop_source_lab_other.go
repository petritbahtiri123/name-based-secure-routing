//go:build !windows && roadmap_fixture

package fixture

import (
	"crypto/ed25519"
	"crypto/rand"

	"nbsr.local/client/nbsr-go-client/internal/authority"
)

// Existing non-Windows synthetic lab remains explicitly ephemeral; there is
// no implicit fallback for protected commissioning.
func prepareDesktopSourceMaterial(dir string, route authority.AcquireRequest, restore *DesktopLabCommissioning, protected bool) (*desktopSourceMaterial, error) {
	if protected {
		return prepareProtectedDesktopSourceMaterial(dir, route, restore)
	}
	if restore != nil {
		return nil, authority.ErrInvalidAuthority
	}
	m := &desktopSourceMaterial{}
	for _, dst := range []*ed25519.PrivateKey{&m.route, &m.acp, &m.enrollment} {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			m.clear()
			return nil, err
		}
		*dst = key
	}
	var err error
	m.certificate, m.roots, _, err = generateTLS(dir)
	if err != nil {
		m.clear()
		return nil, err
	}
	return m, nil
}

func prepareDesktopSourceOperator(dir string, route authority.AcquireRequest, registry *desktopRegistry, policy *desktopRouteIssuer, material *desktopSourceMaterial, reopen bool) (*authority.DesktopLabOperator, error) {
	if material.commissioning != nil {
		return prepareProtectedDesktopSourceOperator(dir, route, registry, policy, material, reopen)
	}
	if reopen {
		return nil, authority.ErrInvalidAuthority
	}
	return authority.NewDesktopLabOperator(route, DesktopLabNow, registry, policy)
}
