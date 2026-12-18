package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalOperatorStartupDecision(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	input := localStartupExpectation{binding: [32]byte{1}, challenge: [32]byte{2},
		key: [32]byte(pub), minimum: 7, floorCheckpoint: CheckpointDigest{3}}
	checkpoint := CheckpointDigest{3}
	message := append([]byte(localStartupDomain), input.binding[:]...)
	message = append(message, input.challenge[:]...)
	message = append(message, checkpoint[:]...)
	message = binary.BigEndian.AppendUint64(message, 7)
	message = binary.BigEndian.AppendUint64(message, 100)
	message = binary.BigEndian.AppendUint64(message, 130)
	signed := append(message, ed25519.Sign(key, message)...)
	got, err := verifyLocalStartupDecision(input, signed, 101)
	if err != nil || got.generation != 7 || got.checkpoint != checkpoint || got.expires != 130 {
		t.Fatalf("valid local decision: %+v %v", got, err)
	}
	assertRejected := func(name string, scope localStartupExpectation, token []byte, now uint64) {
		t.Helper()
		got, err := verifyLocalStartupDecision(scope, token, now)
		if !errors.Is(err, ErrInvalidAuthority) || got != (localStartupDecision{}) {
			t.Fatalf("%s accepted or returned a decision: %+v %v", name, got, err)
		}
	}
	for name, scope := range map[string]localStartupExpectation{
		"another configuration": {binding: [32]byte{9}, challenge: input.challenge, key: input.key, minimum: 7, floorCheckpoint: CheckpointDigest{3}},
		"previous boot":         {binding: input.binding, challenge: [32]byte{9}, key: input.key, minimum: 7, floorCheckpoint: CheckpointDigest{3}},
		"wrong key":             {binding: input.binding, challenge: input.challenge, key: [32]byte{9}, minimum: 7, floorCheckpoint: CheckpointDigest{3}},
		"below floor":           {binding: input.binding, challenge: input.challenge, key: input.key, minimum: 8, floorCheckpoint: CheckpointDigest{3}},
		"unprovisioned":         {binding: input.binding, challenge: input.challenge, key: input.key},
	} {
		assertRejected(name, scope, signed, 101)
	}
	conflict := input
	conflict.floorCheckpoint = CheckpointDigest{4}
	assertRejected("same generation, different checkpoint", conflict, signed, 101)
	assertRejected("expired", input, signed, 130)
	assertRejected("future", input, signed, 99)
	assertRejected("extra bytes", input, append(append([]byte(nil), signed...), 0), 101)
	changed := append([]byte(nil), signed...)
	changed[len(changed)-1] ^= 1
	assertRejected("modified signature", input, changed, 101)
}

func TestAuthorizeLocalStartupPersistsOnlyVerifiedCheckpoint(t *testing.T) {
	ctx := context.Background()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(idempotencyTestRoot(t), "startup-floor.json")
	store := singleScopeFloorFile{path: path, sourceOperator: "operator", profile: "private-app"}
	config := localStartupConfig{
		installation: [32]byte{1}, configDigest: [32]byte{2},
		sourceOperator: "operator", profile: "private-app",
		gateway: netip.MustParseAddrPort("127.0.0.1:18080"),
		proxy:   netip.MustParseAddrPort("127.0.0.1:18081"),
		origin:  netip.MustParseAddrPort("127.0.0.1:18082"),
	}
	input, err := config.expectation([32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(message []byte) []byte { return append(message, ed25519.Sign(key, message)...) }
	checkpoint := func(generation byte) []byte {
		m := append([]byte(localCheckpointDomain), input.binding[:]...)
		digest := CheckpointDigest{generation}
		m = append(m, digest[:]...)
		return sign(binary.BigEndian.AppendUint64(m, uint64(generation)))
	}
	decision := func(generation byte, challenge [32]byte) []byte {
		m := append([]byte(localStartupDomain), input.binding[:]...)
		m = append(m, challenge[:]...)
		digest := CheckpointDigest{generation}
		m = append(m, digest[:]...)
		m = binary.BigEndian.AppendUint64(m, uint64(generation))
		m = binary.BigEndian.AppendUint64(m, 100)
		return sign(binary.BigEndian.AppendUint64(m, 130))
	}
	seed := SignedGenerationFloor{SourceOperator: "operator", Profile: "private-app",
		Generation: 7, Checkpoint: CheckpointDigest{7}, SignedEvidence: checkpoint(7)}
	file, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	now := func() uint64 { return 101 }
	start := func(fresh, stable []byte) (localStartupDecision, error) {
		return authorizeLocalStartup(ctx, store, input, fresh, stable, now)
	}
	if _, err := start(decision(8, input.challenge), checkpoint(8)); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("missing retained floor: %v", err)
	}
	if err := os.WriteFile(path, file, 0600); err != nil {
		t.Fatal(err)
	}
	assertFloor := func(n AuthorityGeneration) {
		t.Helper()
		got, err := store.Load(ctx, "operator", "private-app")
		if err != nil || got.Generation != n {
			t.Fatalf("floor=%d err=%v, expected %d", got.Generation, err, n)
		}
	}
	if _, err := start(decision(8, input.challenge), checkpoint(7)); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("wrong next checkpoint: %v", err)
	}
	assertFloor(7)
	if got, err := start(decision(8, input.challenge), checkpoint(8)); err != nil || got.generation != 8 {
		t.Fatalf("fresh startup proof: %+v %v", got, err)
	}
	assertFloor(8)
	previous := input.challenge
	wrongConfig := config
	wrongConfig.origin = netip.MustParseAddrPort("127.0.0.1:18083")
	wrong, err := wrongConfig.expectation([32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authorizeLocalStartup(ctx, store, wrong, decision(8, previous), checkpoint(8), now); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("changed origin reused the retained floor: %v", err)
	}
	input, err = config.expectation([32]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := start(decision(8, previous), checkpoint(8)); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("replayed startup proof: %v", err)
	}
	if _, err := start(decision(7, input.challenge), checkpoint(7)); !errors.Is(err, ErrInvalidAuthority) {
		t.Fatalf("rolled back proof: %v", err)
	}
	if got, err := start(decision(8, input.challenge), checkpoint(8)); err != nil || got.generation != 8 {
		t.Fatalf("fresh restart at same checkpoint: %+v %v", got, err)
	}
	assertFloor(8)
	calls := 0
	clock := func() uint64 {
		calls++
		if calls == 1 {
			return 101
		}
		return 130
	}
	got, err := authorizeLocalStartup(ctx, store, input, decision(9, input.challenge), checkpoint(9), clock)
	if !errors.Is(err, ErrInvalidAuthority) || got != (localStartupDecision{}) {
		t.Fatalf("expired during commit: %+v %v", got, err)
	}
	assertFloor(9)
	tampered := seed
	tampered.SignedEvidence = checkpoint(8)
	file, err = json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, file, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := start(decision(8, input.challenge), checkpoint(8)); !errors.Is(err, ErrFloorInvalid) {
		t.Fatalf("incorrect retained signature binding: %v", err)
	}
}
