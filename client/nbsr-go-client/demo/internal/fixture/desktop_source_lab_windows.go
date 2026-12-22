//go:build windows && roadmap_fixture

package fixture

import "nbsr.local/client/nbsr-go-client/internal/authority"

func prepareDesktopSourceMaterial(dir string, route authority.AcquireRequest, restore *DesktopLabCommissioning, _ bool) (*desktopSourceMaterial, error) {
	return prepareProtectedDesktopSourceMaterial(dir, route, restore)
}
func prepareDesktopSourceOperator(dir string, route authority.AcquireRequest, registry *desktopRegistry, policy *desktopRouteIssuer, material *desktopSourceMaterial, reopen bool) (*authority.DesktopLabOperator, error) {
	return prepareProtectedDesktopSourceOperator(dir, route, registry, policy, material, reopen)
}
