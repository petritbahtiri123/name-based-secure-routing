// Package testfixture provides owned paths for demo tests, never caller-path repair.
package testfixture

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TempDir resolves only a newly created testing-owned directory. Production
// storage validation still rejects aliases supplied by callers.
func TempDir(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("resolve owned demo fixture %q: %v", root, err)
	}
	t.Logf("owned demo fixture: supplied=%q resolved=%q", root, resolved)
	return resolved
}

// UseAliasedTemp reproduces the non-canonical OS temp parent observed on
// Windows CI using a synthetic symlink on Unix. Windows CI retains its actual
// short-name environment; do not require symlink privileges there.
func UseAliasedTemp(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	root := TempDir(t)
	target := filepath.Join(root, "temp")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Symlink(target, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", alias)
	t.Cleanup(func() {
		entries, err := os.ReadDir(target)
		if err != nil || len(entries) != 0 {
			t.Errorf("owned lab temp not cleaned: %d entries, %v", len(entries), err)
		}
	})
}
