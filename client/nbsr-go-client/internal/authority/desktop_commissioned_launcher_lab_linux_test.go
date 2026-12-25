//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
)

func TestCommissionedLauncherWorkerPins(t *testing.T) {
	root := idempotencyTestRoot(t)
	dir := filepath.Join(root, "workers")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 100)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	raw[18] = 0x3e
	source := filepath.Join(dir, "nbsr-commissioned-source-lab")
	gateway := filepath.Join(dir, "nbsr-commissioned-gateway-lab")
	if err := os.WriteFile(source, raw, 0700); err != nil {
		t.Fatal(err)
	}
	distinct := append(raw, 1)
	if err := os.WriteFile(gateway, distinct, 0700); err != nil {
		t.Fatal(err)
	}
	good := commissionedPinnedWorker{Path: source, SHA256: sha256.Sum256(raw)}
	f, e := openCommissionedPinnedWorker(good, "source")
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	for name, v := range map[string]commissionedPinnedWorker{
		"wrong pin":   {Path: source, SHA256: [32]byte{1}},
		"missing pin": {Path: source},
		"role swap":   {Path: gateway, SHA256: sha256.Sum256(distinct)},
		"relative":    {Path: "nbsr-commissioned-source-lab", SHA256: good.SHA256},
	} {
		t.Run(name, func(t *testing.T) {
			if f, e := openCommissionedPinnedWorker(v, "source"); e == nil {
				f.Close()
				t.Fatal("invalid worker accepted")
			}
		})
	}
	if err := os.Chmod(source, 0755); err != nil {
		t.Fatal(err)
	}
	if f, e := openCommissionedPinnedWorker(good, "source"); e == nil {
		f.Close()
		t.Fatal("public worker accepted")
	}
	if err := os.Chmod(source, 0700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(root, "linked")
	if err := os.Mkdir(linkDir, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(linkDir, filepath.Base(source))
	if err := os.Symlink(source, link); err != nil {
		t.Fatal(err)
	}
	if f, e := openCommissionedPinnedWorker(commissionedPinnedWorker{Path: link, SHA256: good.SHA256}, "source"); e == nil {
		f.Close()
		t.Fatal("linked executable accepted")
	}
}

func TestCommissionedLauncherRejectsStaleAndWrongRoles(t *testing.T) {
	root := idempotencyTestRoot(t)
	workers := filepath.Join(root, "workers")
	srcRoot := filepath.Join(root, "source")
	gwRoot := filepath.Join(root, "gateway")
	for _, d := range []string{workers, srcRoot, gwRoot} {
		if e := os.Mkdir(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	raw := make([]byte, 100)
	copy(raw, []byte{0x7f, 'E', 'L', 'F', 2, 1})
	raw[18] = 0x3e
	src := commissionedPinnedWorker{Path: filepath.Join(workers, "nbsr-commissioned-source-lab"), SHA256: sha256.Sum256(raw)}
	graw := append(raw, 1)
	gw := commissionedPinnedWorker{Path: filepath.Join(workers, "nbsr-commissioned-gateway-lab"), SHA256: sha256.Sum256(graw)}
	if e := os.WriteFile(src.Path, raw, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(gw.Path, graw, 0700); e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	pair, e := newCommissionedPairLauncher(ctx, src, gw, srcRoot, gwRoot, "admin")
	if e != nil {
		t.Fatal(e)
	}
	pair.Abort()
	if pair, e = newCommissionedPairLauncher(ctx, gw, src, srcRoot, gwRoot, "admin"); e == nil {
		pair.Abort()
		t.Fatal("role swap accepted")
	}
	if pair, e = newCommissionedPairLauncher(ctx, src, gw, srcRoot, srcRoot, "admin"); e == nil {
		pair.Abort()
		t.Fatal("shared root accepted")
	}
	if e = os.WriteFile(filepath.Join(gwRoot, "stale"), []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	if pair, e = newCommissionedPairLauncher(ctx, src, gw, srcRoot, gwRoot, "admin"); e == nil {
		pair.Abort()
		t.Fatal("stale root accepted")
	}
}
