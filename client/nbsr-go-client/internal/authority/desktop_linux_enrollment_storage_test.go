//go:build linux && roadmap_fixture

package authority

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDesktopLinuxEnrollmentRootAndLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	paths, err := ResolveEnrollmentStatePathsForTest(root)
	if err != nil {
		t.Fatalf("private root rejected: %v", err)
	}
	forged := paths
	forged.StatePath = filepath.Join(root, "other.bin")
	if err := validateEnrollmentStatePaths(forged); err == nil {
		t.Fatal("forged state path accepted")
	}
	lock, err := AcquireEnrollmentStateLock(paths)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if other, err := AcquireEnrollmentStateLock(paths); !errors.Is(err, ErrStorageBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatalf("expected busy lock, got %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := AcquireEnrollmentStateLock(paths)
	if err != nil {
		t.Fatal(err)
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveEnrollmentStatePathsForTest(root); err == nil {
		t.Fatal("public root accepted")
	}
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(filepath.Dir(root), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveEnrollmentStatePathsForTest(alias); err == nil {
		t.Fatal("symlink root accepted")
	}
	if _, err := ResolveEnrollmentStatePaths(); !errors.Is(err, ErrStorageUnsupported) {
		t.Fatal("implicit platform profile enabled")
	}
}

func TestDesktopLinuxEnrollmentAtomicLifecycle(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, enrollmentStateFileName)
	if _, found, err := readEnrollmentStateBlob(path); err != nil || found {
		t.Fatalf("missing state: %v %v", found, err)
	}
	if err := replaceEnrollmentStateAtomically(path, []byte("new")); err == nil {
		t.Fatal("replaced absent state")
	}
	if err := writeEnrollmentStateAtomically(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	if err := writeEnrollmentStateAtomically(path, []byte("bad")); err == nil {
		t.Fatal("overwrote initial state")
	}
	data, found, err := readEnrollmentStateBlob(path)
	if err != nil || !found || !bytes.Equal(data, []byte("old")) {
		t.Fatal("initial state not preserved")
	}
	if err := replaceEnrollmentStateAtomically(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	data, found, err = readEnrollmentStateBlob(path)
	if err != nil || !found || !bytes.Equal(data, []byte("new")) {
		t.Fatal("replacement state incorrect")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("state permissions not private")
	}
	if err := os.WriteFile(path+".tmp", []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(root, "keep.tmp")
	if err := os.WriteFile(unrelated, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cleanupEnrollmentStateTemps(root); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("owned temporary not cleaned")
	}
	if kept, err := os.ReadFile(unrelated); err != nil || string(kept) != "keep" {
		t.Fatal("unrelated file changed")
	}
}

func TestDesktopLinuxEnrollmentRejectsUnsafeFiles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, enrollmentStateFileName)
	// Prove the fixture root is accepted before testing rejection of unsafe entries.
	if _, found, err := readEnrollmentStateBlob(path); err != nil || found {
		t.Fatalf("private root rejected: %v %v", found, err)
	}
	sibling := filepath.Join(root, "sibling")
	if err := os.WriteFile(sibling, []byte("safe"), 0600); err != nil {
		t.Fatal(err)
	}
	reject := func() {
		t.Helper()
		if _, _, err := readEnrollmentStateBlob(path); err == nil {
			t.Fatal("unsafe file read")
		}
		if err := replaceEnrollmentStateAtomically(path, []byte("bad")); err == nil {
			t.Fatal("unsafe destination replaced")
		}
		data, err := os.ReadFile(sibling)
		if err != nil || string(data) != "safe" {
			t.Fatal("sibling changed")
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(sibling, path); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Link(sibling, path); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.WriteFile(path, []byte("public"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.WriteFile(path, bytes.Repeat([]byte{1}, maxEnrollmentStateBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	reject()
	if err := os.Symlink(sibling, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := cleanupEnrollmentStateTemps(root); err == nil {
		t.Fatal("unsafe temporary accepted")
	}
	if _, err := os.Lstat(path + ".tmp"); err != nil {
		t.Fatal("unsafe temporary deleted")
	}
}
