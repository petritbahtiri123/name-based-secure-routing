//go:build connector_development && stage6_quic

package stage6

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// Set at link time from the separately built development worker.
var workerSHA256 string

func launch(role, scope string) {
	exe, err := os.Executable()
	if err != nil || len(workerSHA256) != 64 {
		return
	}
	path := filepath.Join(filepath.Dir(exe), "go-stage6")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(f, info.Size()+1)); err != nil || n != info.Size() || hex.EncodeToString(h.Sum(nil)) != workerSHA256 {
		return
	}
	env := []string{"NBSR_STAGE6_PAIR=" + scope, "NBSR_STAGE5_PAIR=" + scope}
	epoch, current := os.LookupEnv("NBSR_STAGE6_CURRENT_EPOCH")
	if label, matrix := os.LookupEnv("NBSR_STAGE6_MATRIX"); matrix {
		grant := os.Getenv("NBSR_STAGE6_GRANT")
		if pin, live := os.LookupEnv("NBSR_STAGE6_LIVE_TEST"); live {
			if len(pin) != 64 || grant != "" {
				return
			}
			env = append(env, "NBSR_STAGE6_LIVE_TEST="+pin)
		} else if grant == "" {
			return
		}
		if !current || len(grant) > 8192 {
			return
		}
		switch label {
		case "allow", "controller", "normal", "emergency":
			env = append(env, "NBSR_STAGE6_MATRIX="+label, "NBSR_STAGE6_GRANT="+grant)
		default:
			return
		}
	} else if current && scope != "local" {
		return
	}
	if current {
		if epoch == "" {
			return
		}
		env = append(env, "NBSR_STAGE6_CURRENT_EPOCH="+epoch)
	}
	test, timeout := "TestStage6PairRelay", "18s"
	if role == "operator" {
		test, timeout = "TestStage6DevelopmentOperator", "11s"
		mode := "development"
		if current {
			mode = "development-current"
		}
		env = append(env, "NBSR_STAGE6_OPERATOR="+mode)
	} else {
		env = append(env, "NBSR_STAGE6_INITIAL=development")
	}
	// Execute the checked descriptor, preserving supervision and private pipes.
	_ = syscall.Exec("/proc/self/fd/"+strconv.Itoa(int(f.Fd())), []string{path, "-test.run=^" + test + "$", "-test.count=1", "-test.timeout=" + timeout}, env)
}
