package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (i LocalRuntimeInstallation) localScope() localStartupConfig {
	return localStartupConfig{installation: i.Installation, configDigest: i.ConfigDigest, sourceOperator: i.SourceOperator,
		profile: "private-app", gateway: i.Gateway, proxy: i.Proxy, origin: i.Origin}
}

// CreateLocalOperatorDirectory provisions a fresh directory, never modifying
// an existing directory or its permissions.
func CreateLocalOperatorDirectory(path string) error {
	if _, err := validateIdempotencyStorePath(path); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0700); err != nil {
		return err
	}
	if err := setLocalOperatorDirectoryACL(path); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func NewLocalOperatorKey(path string) ([32]byte, error) {
	var zero [32]byte
	if _, err := validateIdempotencyStorePath(path); err != nil {
		return zero, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return zero, err
	}
	defer clear(key)
	seed := key.Seed()
	defer clear(seed)
	blob, err := protectLocalOperatorKey(path, seed)
	if err != nil {
		return zero, err
	}
	defer clear(blob)
	if err = writeLocalOperatorKey(path, blob); err != nil {
		return zero, err
	}
	return [32]byte(pub), nil
}

func writeLocalOperatorKey(path string, blob []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(blob); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func localOperatorMaterial(i LocalRuntimeInstallation, state, key string) (localOperatorSigner, singleScopeFloorFile, error) {
	scope := i.localScope()
	authority, err := validateIdempotencyStorePath(state)
	if err != nil {
		return localOperatorSigner{}, singleScopeFloorFile{}, err
	}
	retained, err := validateIdempotencyStorePath(i.RetainedStatePath)
	if err != nil {
		return localOperatorSigner{}, singleScopeFloorFile{}, err
	}
	key, err = validateIdempotencyStorePath(key)
	if err != nil {
		return localOperatorSigner{}, singleScopeFloorFile{}, err
	}
	// Keep authoritative state and private material out of the restored
	// gateway state directory, not merely in a differently named file.
	ownerDir, retainedDir := filepath.Dir(authority), filepath.Dir(retained)
	below := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))))
	}
	if validateLocalOperatorDirectory(ownerDir) != nil || validateLocalOperatorDirectory(retainedDir) != nil || below(ownerDir, retainedDir) || below(retainedDir, ownerDir) || !sameFilesystemPath(filepath.Dir(key), ownerDir) {
		return localOperatorSigner{}, singleScopeFloorFile{}, ErrStoragePathRejected
	}
	f, err := os.Open(key)
	if err != nil {
		return localOperatorSigner{}, singleScopeFloorFile{}, err
	}
	defer f.Close()
	blob, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(blob) > 4096 {
		return localOperatorSigner{}, singleScopeFloorFile{}, ErrInvalidAuthority
	}
	defer clear(blob)
	raw, err := unprotectLocalOperatorKey(key, blob)
	if err != nil || len(raw) != ed25519.SeedSize {
		return localOperatorSigner{}, singleScopeFloorFile{}, ErrInvalidAuthority
	}
	defer clear(raw)
	signer := localOperatorSigner{config: scope, key: i.AuthorityKey, signer: ed25519.NewKeyFromSeed(raw)}
	if _, err = signer.boundKey(); err != nil {
		return localOperatorSigner{}, singleScopeFloorFile{}, err
	}
	return signer, singleScopeFloorFile{path: authority, sourceOperator: scope.sourceOperator, profile: scope.profile}, nil
}

func ServeLocalOperatorStartup(ctx context.Context, i LocalRuntimeInstallation, state, key string, in io.Reader, out io.Writer) error {
	s, store, err := localOperatorMaterial(i, state, key)
	if err != nil {
		return err
	}
	defer clear(s.signer.(ed25519.PrivateKey))
	return s.serveStartupPipe(ctx, store, in, out, uint64(time.Now().Unix()))
}

// Initialize both stores only through a deliberate operator operation.
// Start never creates, replaces, or repairs either trust store.
func ProvisionLocalOperator(ctx context.Context, i LocalRuntimeInstallation, state, key string, grants [][32]byte) error {
	s, store, err := localOperatorMaterial(i, state, key)
	if err != nil {
		return err
	}
	defer clear(s.signer.(ed25519.PrivateKey))
	p, err := newLocalGrantPolicy(grants)
	if err != nil {
		return err
	}
	floor := singleScopeFloorFile{path: i.RetainedStatePath, sourceOperator: i.SourceOperator, profile: "private-app"}
	if _, err = os.Lstat(i.RetainedStatePath); !os.IsNotExist(err) {
		return ErrFloorInvalid
	}
	if err = s.provision(ctx, store, p.checkpoint()); err != nil {
		return err
	}
	return s.provision(ctx, floor, p.checkpoint())
}

func UpdateLocalOperatorPolicy(ctx context.Context, i LocalRuntimeInstallation, state, key string, grants [][32]byte) error {
	s, store, err := localOperatorMaterial(i, state, key)
	if err != nil {
		return err
	}
	defer clear(s.signer.(ed25519.PrivateKey))
	p, err := newLocalGrantPolicy(grants)
	if err != nil {
		return err
	}
	return s.advance(ctx, store, p.checkpoint())
}
