//go:build roadmap_fixture && (windows || linux)

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// DesktopLabSoftwareIdentity is the explicit software-custody profile of the
// isolated desktop lab, not a non-exportable key or a production installation.
type DesktopLabSoftwareIdentity struct {
	Signer identity.Signer
	Store  *FileEnrollmentStateStore
}

func desktopLabSoftwareKeyHeader(operator, profile string) []byte {
	b := append([]byte("NBSR-DESKTOP-LAB-SOFTWARE-KEY-v1\x00"), byte(len(operator)))
	b = append(b, operator...)
	b = append(b, byte(len(profile)))
	return append(b, profile...)
}

func encodeDesktopLabSoftwareKey(operator, profile string, seed []byte) ([]byte, error) {
	if !validTextID(operator) || !validTextID(profile) || len(seed) != ed25519.SeedSize {
		return nil, ErrInvalidAuthority
	}
	return append(desktopLabSoftwareKeyHeader(operator, profile), seed...), nil
}

func desktopLabSoftwareRef(public ed25519.PublicKey) identity.KeyRef {
	digest := sha256.Sum256(public)
	return identity.KeyRef{ID: digest, Thumbprint: digest, Purpose: identity.PurposeDeviceACPRequest, Generation: 1}
}

// Provision is explicit and one-shot: even a partially initialized directory
// may not be silently reset. The caller supplies a new, isolated lab root.
func ProvisionDesktopLabSoftwareIdentity(ctx context.Context, root, operator, profile string) (result *DesktopLabSoftwareIdentity, resultErr error) {
	if ctx == nil || ctx.Err() != nil || !validTextID(operator) || !validTextID(profile) || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, ErrInvalidAuthority
	}
	if err := CreateLocalOperatorDirectory(root); err != nil {
		return nil, err
	}
	store, err := newFileEnrollmentStateStoreForTest(root)
	if err != nil {
		return nil, err
	}
	lock, err := AcquireEnrollmentStateLock(store.paths)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := lock.Close(); resultErr == nil && err != nil {
			result, resultErr = nil, err
		}
	}()
	if _, found, err := readEnrollmentStateBlob(store.paths.StatePath); err != nil || found {
		return nil, ErrTerminalEnrollment
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(private)
	seed := private.Seed()
	raw, err := encodeDesktopLabSoftwareKey(operator, profile, seed)
	clear(seed)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	protected, err := protectDesktopLabSoftwareKey(raw)
	if err != nil {
		return nil, err
	}
	defer clear(protected)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err = writeEnrollmentStateIntegrityBlobAtomically(filepath.Join(root, desktopLabSoftwareKeyFile), protected); err != nil {
		return nil, err
	}
	signer := desktopLabSoftwareSigner(store, operator, profile, desktopLabSoftwareRef(public), nil)
	if _, err = signer.PublicKey(ctx); err != nil {
		return nil, err
	}
	return &DesktopLabSoftwareIdentity{Signer: signer, Store: store}, nil
}

// Open never generates keys or repairs enrollment. The verified stored device
// identity pins the key; the runtime still requires fresh authority evidence.
func OpenDesktopLabSoftwareIdentity(ctx context.Context, root, operator, profile string, now uint64) (*DesktopLabSoftwareIdentity, error) {
	if ctx == nil || ctx.Err() != nil || !validTextID(operator) || !validTextID(profile) || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, ErrInvalidAuthority
	}
	store, err := newFileEnrollmentStateStoreForTest(root)
	if err != nil {
		return nil, err
	}
	state, err := LoadEnrollmentState(ctx, store, now)
	if err != nil {
		return nil, err
	}
	if state.Identity.SourceOperatorID != operator {
		return nil, ErrBindingMismatch
	}
	signer := desktopLabSoftwareSigner(store, operator, profile, state.Identity.SigningKey, &state.Identity)
	if _, err = signer.PublicKey(ctx); err != nil {
		return nil, err
	}
	return &DesktopLabSoftwareIdentity{Signer: signer, Store: store}, nil
}

func desktopLabSoftwareSigner(store *FileEnrollmentStateStore, operator, profile string, ref identity.KeyRef, enrolled *identity.DeviceIdentity) identity.Signer {
	return &deviceSigner{operator, profile, ref, func(ctx context.Context, scope, p string, requested identity.KeyRef) (identity.Signer, error) {
		if ctx.Err() != nil || scope != operator || p != profile || requested != ref {
			return nil, ErrBindingMismatch
		}
		if err := validateEnrollmentStatePaths(store.paths); err != nil {
			return nil, err
		}
		if enrolled != nil {
			current, found, err := store.Load(ctx)
			if err != nil || !found || current != *enrolled {
				return nil, ErrUnknownIdentity
			}
		}
		blob, found, err := readEnrollmentStateBlob(filepath.Join(store.paths.Root, desktopLabSoftwareKeyFile))
		if err != nil || !found {
			return nil, ErrUnknownIdentity
		}
		raw, err := unprotectDesktopLabSoftwareKey(blob)
		if err != nil {
			return nil, ErrUnknownIdentity
		}
		defer clear(raw)
		header := desktopLabSoftwareKeyHeader(operator, profile)
		if len(raw) != len(header)+ed25519.SeedSize || !bytes.Equal(raw[:len(header)], header) {
			return nil, ErrBindingMismatch
		}
		private := ed25519.NewKeyFromSeed(raw[len(header):])
		defer clear(private)
		if desktopLabSoftwareRef(private.Public().(ed25519.PublicKey)) != ref {
			return nil, ErrBindingMismatch
		}
		return identity.NewMemorySigner(ref, private)
	}}
}
