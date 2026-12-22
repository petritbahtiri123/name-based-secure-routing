//go:build linux && roadmap_fixture

package authority

import (
	"io"
	"path/filepath"

	"golang.org/x/sys/unix"
)

const linuxEnrollmentIntegrityPurpose = "nbsr-desktop-enrollment-integrity-v1"

func protectEnrollmentStateIntegrityBlob(raw []byte) ([]byte, error) {
	return desktopSystemdCredential(linuxEnrollmentIntegrityPurpose, true, raw)
}
func unprotectEnrollmentStateIntegrityBlob(raw []byte) ([]byte, error) {
	return desktopSystemdCredential(linuxEnrollmentIntegrityPurpose, false, raw)
}

func writeEnrollmentStateAtomically(path string, payload []byte) error {
	return writeLinuxEnrollmentBlob(path, payload, false)
}
func replaceEnrollmentStateAtomically(path string, payload []byte) error {
	return writeLinuxEnrollmentBlob(path, payload, true)
}
func writeEnrollmentStateIntegrityBlobAtomically(path string, blob []byte) error {
	return writeLinuxEnrollmentBlob(path, blob, false)
}

func readEnrollmentStateBlob(path string) ([]byte, bool, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, false, ErrStoragePathRejected
	}
	dir, err := openLinuxEnrollmentDir(filepath.Dir(path))
	if err != nil {
		return nil, false, err
	}
	defer dir.Close()
	name := filepath.Base(path)
	st, found, err := linuxEnrollmentEntry(dir, name)
	if err != nil || !found {
		return nil, false, err
	}
	if st.Size <= 0 || st.Size > maxEnrollmentStateBytes {
		return nil, false, ErrInvalidAuthority
	}
	file, err := openLinuxEnrollmentFile(dir, name, unix.O_RDONLY, &st)
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxEnrollmentStateBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxEnrollmentStateBytes {
		clear(raw)
		return nil, false, ErrInvalidAuthority
	}
	return raw, true, nil
}

func writeLinuxEnrollmentBlob(path string, payload []byte, replace bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(payload) == 0 || len(payload) > maxEnrollmentStateBytes {
		return ErrInvalidAuthority
	}
	dir, err := openLinuxEnrollmentDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	name := filepath.Base(path)
	st, found, err := linuxEnrollmentEntry(dir, name)
	if err != nil || found != replace || (replace && (st.Size <= 0 || st.Size > maxEnrollmentStateBytes)) {
		return ErrStoragePathRejected
	}
	tmp := name + ".tmp"
	file, err := openLinuxEnrollmentFile(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, nil)
	if err != nil {
		return err
	}
	fd := int(dir.Fd())
	moved := false
	defer func() {
		if !moved {
			_ = unix.Unlinkat(fd, tmp, 0)
		}
	}()
	n, err := file.Write(payload)
	if err != nil || n != len(payload) {
		file.Close()
		return ErrStoragePathRejected
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return ErrStoragePathRejected
	}
	if err := file.Close(); err != nil {
		return ErrStoragePathRejected
	}
	if replace {
		current, present, err := linuxEnrollmentEntry(dir, name)
		if err != nil || !present || current.Dev != st.Dev || current.Ino != st.Ino {
			return ErrStoragePathRejected
		}
		err = unix.Renameat(fd, tmp, fd, name)
		if err != nil {
			return ErrStoragePathRejected
		}
	} else if err := unix.Renameat2(fd, tmp, fd, name, unix.RENAME_NOREPLACE); err != nil {
		return ErrStoragePathRejected
	}
	moved = true
	if err := dir.Sync(); err != nil {
		return ErrStoragePathRejected
	}
	return nil
}

func cleanupEnrollmentStateTemps(root string) error {
	dir, err := openLinuxEnrollmentDir(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, name := range []string{enrollmentStateFileName + ".tmp", enrollmentStateIntegrityKeyName + ".tmp"} {
		_, found, err := linuxEnrollmentEntry(dir, name)
		if err != nil {
			return err
		}
		if found && unix.Unlinkat(int(dir.Fd()), name, 0) != nil {
			return ErrStoragePathRejected
		}
	}
	if err := dir.Sync(); err != nil {
		return ErrStoragePathRejected
	}
	return nil
}
