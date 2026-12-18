//go:build !windows

package authority

import (
	"os"
	"path/filepath"
)

func validateLocalOperatorDirectory(path string) error {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return ErrStoragePathRejected
	}
	return nil
}

func setLocalOperatorDirectoryACL(path string) error { return validateLocalOperatorDirectory(path) }

func protectLocalOperatorKey(path string, raw []byte) ([]byte, error) {
	info, err := os.Stat(filepath.Dir(path))
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return nil, ErrStoragePathRejected
	}
	return append([]byte(nil), raw...), nil
}
func unprotectLocalOperatorKey(path string, blob []byte) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrStoragePathRejected
	}
	return protectLocalOperatorKey(path, blob)
}
