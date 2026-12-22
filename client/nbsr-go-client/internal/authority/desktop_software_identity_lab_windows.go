//go:build windows && roadmap_fixture

package authority

const desktopLabSoftwareKeyFile = "device-software.dpapi"

func protectDesktopLabSoftwareKey(raw []byte) ([]byte, error) {
	return protectEnrollmentStateIntegrityBlob(raw)
}
func unprotectDesktopLabSoftwareKey(blob []byte) ([]byte, error) {
	return unprotectEnrollmentStateIntegrityBlob(blob)
}
