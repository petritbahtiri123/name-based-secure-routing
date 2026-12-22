//go:build roadmap_fixture && !windows && !linux

package client

import (
	"context"
	"nbsr.local/client/nbsr-go-client/internal/authority"
)

func newProtectedDesktopControlIdentity(string, string, string) (desktopControlIdentity, error) {
	return desktopControlIdentity{}, authority.ErrStorageUnsupported
}
func newProtectedDesktopControlProof(string) (*TSProofOwner, func() error, error) {
	return nil, nil, authority.ErrStorageUnsupported
}
func (*DesktopControlSession) ProtectedProfile() (DesktopControlProfile, error) {
	return DesktopControlProfile{}, authority.ErrStorageUnsupported
}
func OpenDesktopControlSession(context.Context, string, DesktopControlProfile) (*DesktopControlSession, error) {
	return nil, authority.ErrStorageUnsupported
}
