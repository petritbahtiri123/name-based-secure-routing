package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestProvisionedLocalOperatorSigner(t *testing.T) {
	ctx := context.Background()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, wrong, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := localStartupConfig{installation: [32]byte{1}, configDigest: [32]byte{2},
		sourceOperator: "operator", profile: "private-app",
		gateway: netip.MustParseAddrPort("127.0.0.1:18080"), proxy: netip.MustParseAddrPort("127.0.0.1:18081"),
		origin: netip.MustParseAddrPort("127.0.0.1:18082")}
	store := singleScopeFloorFile{path: filepath.Join(idempotencyTestRoot(t), "floor.json"),
		sourceOperator: config.sourceOperator, profile: config.profile}
	signer := localOperatorSigner{config: config, key: [32]byte(pub), signer: private}
	checkpoint := CheckpointDigest{1}
	if err := signer.provision(ctx, store, checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := signer.provision(ctx, store, CheckpointDigest{2}); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("duplicate provisioning: %v", err)
	}
	input, err := config.expectation([32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	s := signer
	s.signer = wrong
	if _, _, err := s.issue(ctx, store, input.binding, input.challenge, 101); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("wrong signer: %v", err)
	}
	if _, _, err := signer.issue(ctx, store, [32]byte{9}, input.challenge, 101); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("wrong binding: %v", err)
	}
	fresh, stable, err := signer.issue(ctx, store, input.binding, input.challenge, 101)
	if err != nil {
		t.Fatal(err)
	}
	// Explicit installation copies the authenticated record, not the key,
	// to a distinct retained-state path for the gateway.
	retained := store
	retained.path = filepath.Join(idempotencyTestRoot(t), "retained.json")
	record, err := os.ReadFile(store.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(retained.path, record, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := authorizeLocalStartup(ctx, retained, input, fresh, stable, func() uint64 { return 102 })
	if err != nil || got.generation != 1 || got.checkpoint != checkpoint {
		t.Fatalf("provision then issue and verify: %+v %v", got, err)
	}
	if err := signer.advance(ctx, store, CheckpointDigest{2}); err != nil {
		t.Fatal(err)
	}
	if err := signer.advance(ctx, store, CheckpointDigest{2}); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("duplicate state: %v", err)
	}
	input, err = config.expectation([32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	fresh, stable, err = signer.issue(ctx, store, input.binding, input.challenge, 103)
	if err != nil {
		t.Fatal(err)
	}
	got, err = authorizeLocalStartup(ctx, retained, input, fresh, stable, func() uint64 { return 104 })
	if err != nil || got.generation != 2 || got.checkpoint != (CheckpointDigest{2}) {
		t.Fatalf("restart with advanced operator checkpoint: %+v %v", got, err)
	}
}

func TestLocalOperatorSignerPrivatePipe(t *testing.T) {
	ctx := context.Background()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := localStartupConfig{installation: [32]byte{1}, configDigest: [32]byte{2},
		sourceOperator: "operator", profile: "private-app",
		gateway: netip.MustParseAddrPort("127.0.0.1:18080"), proxy: netip.MustParseAddrPort("127.0.0.1:18081"),
		origin: netip.MustParseAddrPort("127.0.0.1:18082")}
	store := singleScopeFloorFile{path: filepath.Join(idempotencyTestRoot(t), "floor.json"),
		sourceOperator: config.sourceOperator, profile: config.profile}
	signer := localOperatorSigner{config: config, key: [32]byte(pub), signer: private}
	if err := signer.provision(ctx, store, CheckpointDigest{1}); err != nil {
		t.Fatal(err)
	}
	input, err := config.expectation([32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	request := append(append([]byte(nil), input.binding[:]...), input.challenge[:]...)
	var response bytes.Buffer
	if err := signer.serveStartupPipe(ctx, store, bytes.NewReader(request), &response, 101); err != nil {
		t.Fatal(err)
	}
	fresh, stable, err := readLocalStartupPipe(&response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authorizeLocalStartup(ctx, store, input, fresh, stable, func() uint64 { return 102 }); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{request[:63], append(request, 1)} {
		var rejected bytes.Buffer
		if err := signer.serveStartupPipe(ctx, store, bytes.NewReader(bad), &rejected, 101); err == nil || rejected.Len() != 0 {
			t.Fatalf("bad pipe input returned a result: %v", err)
		}
	}
}
