//go:build linux && roadmap_fixture

package authority

import (
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// OpenZFS reports this local filesystem magic via Linux statfs.
const linuxZFSSuperMagic = 0x2fc12fc1

// Linux custody remains an explicitly provisioned development profile.
func ResolveEnrollmentStatePaths() (EnrollmentStatePaths, error) {
	return EnrollmentStatePaths{}, ErrStorageUnsupported
}

func ResolveEnrollmentStatePathsForTest(root string) (EnrollmentStatePaths, error) {
	dir, err := openLinuxEnrollmentDir(root)
	if err != nil {
		return EnrollmentStatePaths{}, err
	}
	defer dir.Close()
	for _, name := range []string{enrollmentStateFileName, enrollmentStateLockFileName, enrollmentStateIntegrityKeyName} {
		if _, _, err := linuxEnrollmentEntry(dir, name); err != nil {
			return EnrollmentStatePaths{}, err
		}
	}
	return EnrollmentStatePaths{Root: root, StatePath: filepath.Join(root, enrollmentStateFileName), LockPath: filepath.Join(root, enrollmentStateLockFileName), sealedRoot: root}, nil
}

func validateEnrollmentStatePaths(paths EnrollmentStatePaths) error {
	if paths.sealedRoot == "" || paths.Root != paths.sealedRoot || paths.StatePath != filepath.Join(paths.Root, enrollmentStateFileName) || paths.LockPath != filepath.Join(paths.Root, enrollmentStateLockFileName) {
		return ErrStoragePathRejected
	}
	_, err := ResolveEnrollmentStatePathsForTest(paths.Root)
	return err
}

func openLinuxEnrollmentDir(root string) (*os.File, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, ErrStoragePathRejected
	}
	uid := uint32(os.Geteuid())
	// Reject symlinks and untrusted mutable ancestry. A root-owned sticky temp
	// directory is permitted, but the actual enrollment directory is private.
	for p := root; ; p = filepath.Dir(p) {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || (st.Uid != uid && st.Uid != 0) {
			return nil, ErrStoragePathRejected
		}
		if st.Mode&0022 != 0 && (st.Uid != 0 || st.Mode&unix.S_ISVTX == 0) {
			return nil, ErrStoragePathRejected
		}
		if p == root && (st.Uid != uid || st.Mode&07777 != 0700) {
			return nil, ErrStoragePathRejected
		}
		if p == "/" {
			break
		}
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrStoragePathRejected
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uid || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || unix.Fstatfs(fd, &fs) != nil {
		unix.Close(fd)
		return nil, ErrStoragePathRejected
	}
	// The fixture requires a local filesystem with known rename/locking semantics.
	switch fs.Type {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, linuxZFSSuperMagic:
	default:
		unix.Close(fd)
		return nil, ErrStoragePathRejected
	}
	return os.NewFile(uintptr(fd), root), nil
}

func linuxEnrollmentRegular(st *unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

func linuxEnrollmentEntry(dir *os.File, name string) (unix.Stat_t, bool, error) {
	var st unix.Stat_t
	if name == "." || name == ".." || name == "" || filepath.Base(name) != name {
		return st, false, ErrStoragePathRejected
	}
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return st, false, nil
	}
	if err != nil || !linuxEnrollmentRegular(&st) {
		return st, false, ErrStoragePathRejected
	}
	return st, true, nil
}

func openLinuxEnrollmentFile(dir *os.File, name string, flags int, expected *unix.Stat_t) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, ErrStoragePathRejected
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || !linuxEnrollmentRegular(&st) || (expected != nil && (st.Dev != expected.Dev || st.Ino != expected.Ino)) {
		unix.Close(fd)
		return nil, ErrStoragePathRejected
	}
	return os.NewFile(uintptr(fd), name), nil
}

func AcquireEnrollmentStateLock(paths EnrollmentStatePaths) (*EnrollmentStateLock, error) {
	if err := validateEnrollmentStatePaths(paths); err != nil {
		return nil, err
	}
	dir, err := openLinuxEnrollmentDir(paths.Root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := enrollmentStateLockFileName
	st, found, err := linuxEnrollmentEntry(dir, name)
	if err != nil {
		return nil, err
	}
	var lock *os.File
	if found {
		lock, err = openLinuxEnrollmentFile(dir, name, unix.O_RDWR, &st)
	} else {
		lock, err = openLinuxEnrollmentFile(dir, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, nil)
		// Another legitimate caller may create the lock just before our open.
		if err != nil {
			st, found, err = linuxEnrollmentEntry(dir, name)
			if err != nil || !found {
				return nil, ErrStoragePathRejected
			}
			lock, err = openLinuxEnrollmentFile(dir, name, unix.O_RDWR, &st)
		}
	}
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(enrollmentStateLockAcquireTimeout)
	for {
		err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
			lock.Close()
			return nil, ErrStoragePathRejected
		}
		if !time.Now().Before(deadline) {
			lock.Close()
			return nil, ErrStorageBusy
		}
		time.Sleep(enrollmentStateLockRetryDelay)
	}
	return &EnrollmentStateLock{Path: paths.LockPath, closeFn: func() error {
		unlockErr := unix.Flock(int(lock.Fd()), unix.LOCK_UN)
		closeErr := lock.Close()
		return errors.Join(unlockErr, closeErr)
	}}, nil
}
