//go:build linux && roadmap_fixture

package authority

const desktopLabSoftwareKeyFile = "device-software.creds"
const linuxDesktopSoftwarePurpose = "nbsr-desktop-device-seed-v1"

func protectDesktopLabSoftwareKey(raw []byte) ([]byte, error) {
	return desktopSystemdCredential(linuxDesktopSoftwarePurpose, true, raw)
}
func unprotectDesktopLabSoftwareKey(blob []byte) ([]byte, error) {
	return desktopSystemdCredential(linuxDesktopSoftwarePurpose, false, blob)
}
