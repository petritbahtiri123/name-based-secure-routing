//go:build windows && roadmap_fixture

package fixture

import (
	"os"
	"path/filepath"
	"testing"

	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
)

func TestDesktopLabWindowsStartupProtectsAuthority(t *testing.T) {
	root := testfixture.TempDir(t)
	runtime, err := StartDesktopLab(root, authority.ProofKeyThumbprint{1})
	if err != nil {
		t.Fatal(err)
	}
	runtime.Close()
	if _, err := os.Stat(filepath.Join(root, "acp-key.pem")); !os.IsNotExist(err) {
		t.Fatal("desktop authority left a plaintext TLS key")
	}
	for _, path := range []string{"desktop-source/keys/anchor.key", "desktop-source/keys/route.key", "desktop-source/keys/acp.key", "desktop-source/keys/enrollment.key", "desktop-source/keys/tls.key", "desktop-source/state/desktop-policy.json", "desktop-source/anchor/desktop-policy-floor.json"} {
		if info, err := os.Stat(filepath.Join(root, filepath.FromSlash(path))); err != nil || !info.Mode().IsRegular() {
			t.Fatal("missing provisioned authority material", path, err)
		}
	}
	if duplicate, err := StartDesktopLab(root, authority.ProofKeyThumbprint{1}); err == nil {
		duplicate.Close()
		t.Fatal("startup silently replaced commissioned authority")
	}
}

func TestDesktopLabReopenRejectsMissingIdempotencyStore(t *testing.T) {
	root := testfixture.TempDir(t)
	runtime, err := StartDesktopLab(root, authority.ProofKeyThumbprint{1})
	if err != nil {
		t.Fatal(err)
	}
	commissioning := *runtime.Commissioning
	runtime.Close()
	if reopened, err := OpenDesktopLab(root, commissioning); err == nil {
		reopened.Close()
		t.Fatal("missing idempotency store reopened as empty")
	}
}
