//go:build roadmap_fixture && !windows && !linux

package fixture

import "nbsr.local/client/nbsr-go-client/internal/authority"

func prepareProtectedDesktopSourceMaterial(string, authority.AcquireRequest, *DesktopLabCommissioning) (*desktopSourceMaterial, error) {
	return nil, authority.ErrStorageUnsupported
}
func prepareProtectedDesktopSourceOperator(string, authority.AcquireRequest, *desktopRegistry, *desktopRouteIssuer, *desktopSourceMaterial, bool) (*authority.DesktopLabOperator, error) {
	return nil, authority.ErrStorageUnsupported
}
func OpenDesktopLab(string, DesktopLabCommissioning) (*DesktopLabServer, error) {
	return nil, authority.ErrStorageUnsupported
}
