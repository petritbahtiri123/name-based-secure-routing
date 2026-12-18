//go:build windows

package authority

import (
	"golang.org/x/sys/windows"
	"path/filepath"
)

func validateLocalOperatorDirectory(path string) error { return validateOwnershipAndACL(path) }
func setLocalOperatorDirectoryACL(path string) error {
	sid, err := getCurrentProcessSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;" + sid + ")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

func protectLocalOperatorKey(path string, raw []byte) ([]byte, error) {
	if err := validateOwnershipAndACL(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return protectEnrollmentStateIntegrityBlob(raw)
}
func unprotectLocalOperatorKey(path string, blob []byte) ([]byte, error) {
	if err := validateOwnershipAndACL(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := validateOwnershipAndACL(path); err != nil {
		return nil, err
	}
	return unprotectEnrollmentStateIntegrityBlob(blob)
}
