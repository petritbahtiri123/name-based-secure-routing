//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// This is only for directories just created and owned by the test. The
// launcher and stores continue rejecting caller aliases and nonprivate roots.
func ownedWirepeerTestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	actual, e := filepath.EvalSymlinks(dir)
	if e != nil {
		t.Fatal("resolve owned lab fixture", e)
	}
	if runtime.GOOS != "windows" {
		if e = os.Chmod(actual, 0700); e != nil {
			t.Fatal("make owned lab fixture private", e)
		}
	}
	if !coldOwnedDir(actual) {
		t.Fatal("owned lab fixture rejected")
	}
	return actual
}

func TestOwnedWirepeerTestDirCanonicalPrivate(t *testing.T) {
	dir := ownedWirepeerTestDir(t)
	actual, e := filepath.EvalSymlinks(dir)
	if e != nil || actual != dir || !coldOwnedDir(dir) {
		t.Fatal("owned fixture not canonical/private", e)
	}
	st, e := os.Stat(dir)
	if e != nil || !st.IsDir() || (runtime.GOOS != "windows" && st.Mode().Perm() != 0700) {
		t.Fatal("owned fixture mode invalid", e)
	}
}
