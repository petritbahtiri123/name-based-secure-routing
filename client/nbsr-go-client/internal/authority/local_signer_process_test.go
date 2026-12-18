package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const localSignerProcessTestDir = "NBSR_TEST_ONLY_SIGNER_DIR"

func processTestStartupConfig() localStartupConfig {
	return localStartupConfig{
		installation: [32]byte{1}, configDigest: [32]byte{2},
		sourceOperator: "operator", profile: "private-app",
		gateway: netip.MustParseAddrPort("127.0.0.1:18080"),
		proxy:   netip.MustParseAddrPort("127.0.0.1:18081"),
		origin:  netip.MustParseAddrPort("127.0.0.1:18082"),
	}
}

func TestLocalOperatorSignerWorker(t *testing.T) {
	dir := os.Getenv(localSignerProcessTestDir)
	if dir == "" {
		t.Skip("owned subprocess only")
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := processTestStartupConfig()
	signer := localOperatorSigner{config: config, key: [32]byte(pub), signer: private}
	store := singleScopeFloorFile{path: filepath.Join(dir, "authority.json"),
		sourceOperator: config.sourceOperator, profile: config.profile}
	if err := signer.provision(t.Context(), store, CheckpointDigest{1}); err != nil {
		t.Fatal(err)
	}
	// Explicit test enrollment: only a public key goes to the parent.
	if n, err := os.Stdout.Write(pub); err != nil || n != len(pub) {
		t.Fatal("write public key")
	}
	if err := signer.serveStartupPipe(t.Context(), store, os.Stdin, os.Stdout, uint64(time.Now().Unix())); err != nil {
		t.Fatal(err)
	}
	// Keep the binary response free of the go test status trailer.
	os.Exit(0)
}

func TestLocalOperatorSignerSeparateProcess(t *testing.T) {
	dir := idempotencyTestRoot(t)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLocalOperatorSignerWorker$", "-test.timeout=7s")
	for _, k := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"} {
		if value, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, localSignerProcessTestDir+"="+dir)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if cmd.Process.Pid == os.Getpid() {
		t.Fatal("signer was not isolated in a child process")
	}
	var pin [32]byte
	if _, err := io.ReadFull(stdout, pin[:]); err != nil {
		t.Fatal(err)
	}
	conf := processTestStartupConfig()
	expected, err := conf.expectation(pin)
	if err != nil {
		t.Fatal(err)
	}
	request := append(append([]byte(nil), expected.binding[:]...), expected.challenge[:]...)
	if n, err := stdin.Write(request); err != nil || n != len(request) {
		t.Fatal("write challenge", err)
	}
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	fresh, stable, err := readLocalStartupPipe(stdout)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}

	// Explicit setup seeds the test gateway with authenticated public state.
	state, err := os.ReadFile(filepath.Join(dir, "authority.json"))
	if err != nil {
		t.Fatal(err)
	}
	floor := singleScopeFloorFile{path: filepath.Join(idempotencyTestRoot(t), "retained.json"),
		sourceOperator: conf.sourceOperator, profile: conf.profile}
	if err := os.WriteFile(floor.path, state, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := authorizeLocalStartup(ctx, floor, expected, fresh, stable, func() uint64 { return uint64(time.Now().Unix()) })
	if err != nil || got.checkpoint != (CheckpointDigest{1}) {
		t.Fatalf("child proof: %+v %v", got, err)
	}
}

func TestLocalStartupExchangeWorker(t *testing.T) {
	switch os.Getenv("NBSR_TEST_EXCHANGE_REPLY") {
	case "exact":
		if _, err := io.ReadFull(os.Stdin, make([]byte, localStartupPipeRequestBytes)); err != nil {
			t.Fatal(err)
		}
		_, _ = os.Stdout.Write(make([]byte, localStartupDecisionBytes+localCheckpointBytes))
		os.Exit(0)
	case "oversized":
		_, _ = os.Stdout.Write(make([]byte, localStartupDecisionBytes+localCheckpointBytes+1))
		os.Exit(0)
	case "nonzero":
		_, _ = os.Stdout.Write(make([]byte, localStartupDecisionBytes+localCheckpointBytes))
		os.Exit(1)
	default:
		t.Skip("owned subprocess only")
	}
}

func TestLocalStartupExchangeChecksProcessResult(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"exact", "oversized", "nonzero"} {
		t.Run(mode, func(t *testing.T) {
			fresh, stable, err := exchangeOwnedLocalStartup(t.Context(), func(ctx context.Context) *exec.Cmd {
				cmd := exec.CommandContext(ctx, exe, "-test.run=^TestLocalStartupExchangeWorker$")
				for _, k := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR"} {
					if value, ok := os.LookupEnv(k); ok {
						cmd.Env = append(cmd.Env, k+"="+value)
					}
				}
				cmd.Env = append(cmd.Env, "NBSR_TEST_EXCHANGE_REPLY="+mode)
				return cmd
			}, [32]byte{1}, [32]byte{2})
			if mode == "exact" {
				if err != nil || len(fresh) != localStartupDecisionBytes || len(stable) != localCheckpointBytes {
					t.Fatalf("exact reply: %v", err)
				}
			} else if err == nil || fresh != nil || stable != nil {
				t.Fatalf("bad reply escaped: %v", err)
			}
		})
	}
}
