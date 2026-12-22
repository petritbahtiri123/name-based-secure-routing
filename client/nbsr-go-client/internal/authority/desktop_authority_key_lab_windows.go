//go:build windows && roadmap_fixture

package authority

import (
	"bytes"
	"crypto/ed25519"
)

func OpenDesktopLabProtectedKey(path string, pin [32]byte) (ed25519.PrivateKey, error) {
	blob, found, err := readEnrollmentStateBlob(path)
	if err != nil || !found {
		return nil, ErrStoragePathRejected
	}
	defer clear(blob)
	seed, err := unprotectLocalOperatorKey(path, blob)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	if len(seed) != ed25519.SeedSize {
		return nil, ErrInvalidAuthority
	}
	key := ed25519.NewKeyFromSeed(seed)
	if !bytes.Equal(key.Public().(ed25519.PublicKey), pin[:]) {
		clear(key)
		return nil, ErrBindingMismatch
	}
	return key, nil
}

func NewDesktopLabProtectedKey(path string) ([32]byte, error) {
	return NewLocalOperatorKey(path)
}
