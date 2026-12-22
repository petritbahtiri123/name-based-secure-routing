//go:build windows && roadmap_fixture

package client

func newDesktopControlIdentity(dir, operator, profile string) (desktopControlIdentity, error) {
	return newProtectedDesktopControlIdentity(dir, operator, profile)
}
func newDesktopControlProof(dir string) (*TSProofOwner, func() error, error) {
	return newProtectedDesktopControlProof(dir)
}
