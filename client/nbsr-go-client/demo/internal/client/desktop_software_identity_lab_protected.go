//go:build roadmap_fixture && (windows || linux)

package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"

	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func newProtectedDesktopControlIdentity(dir, operator, profile string) (desktopControlIdentity, error) {
	// The private desktop child owns a fresh lab directory. This is not the
	// user's installed credential store and is removed with the child lab.
	root := filepath.Join(dir, "desktop-device")
	provisioned, err := authority.ProvisionDesktopLabSoftwareIdentity(context.Background(), root, operator, profile)
	if err != nil {
		return desktopControlIdentity{}, err
	}
	return desktopControlIdentity{signer: provisioned.Signer, store: provisioned.Store, reopen: func(ctx context.Context, now uint64) (identity.Signer, authority.EnrollmentStateStore, error) {
		reopened, err := authority.OpenDesktopLabSoftwareIdentity(ctx, root, operator, profile, now)
		if err != nil {
			return nil, nil, err
		}
		return reopened.Signer, reopened.Store, nil
	}}, nil
}

// The proof owner is distinct from the ACP device signing key. Reopening
// requires the independently retained pin; no silent replacement.
func openDesktopControlProof(dir string, pin [32]byte) (*TSProofOwner, error) {
	key, err := authority.OpenDesktopLabProtectedKey(filepath.Join(dir, "desktop-proof", "transport-proof.key"), pin)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return NewTSProofOwner(key, 2)
}
func newProtectedDesktopControlProof(dir string) (*TSProofOwner, func() error, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, err
	}
	root := filepath.Join(dir, "desktop-proof")
	if err := authority.CreateLocalOperatorDirectory(root); err != nil {
		return nil, nil, err
	}
	pin, err := authority.NewDesktopLabProtectedKey(filepath.Join(root, "transport-proof.key"))
	if err != nil {
		return nil, nil, err
	}
	owner, err := openDesktopControlProof(dir, pin)
	if err != nil {
		return nil, nil, err
	}
	return owner, desktopProofCheck(dir, pin, owner), nil
}
func desktopProofCheck(dir string, pin [32]byte, owner *TSProofOwner) func() error {
	return func() error {
		reopened, err := openDesktopControlProof(dir, pin)
		if err != nil {
			return err
		}
		defer clear(reopened.private)
		if !bytes.Equal(reopened.public[:], owner.public[:]) || reopened.KeyRef() != owner.KeyRef() {
			return authority.ErrBindingMismatch
		}
		return nil
	}
}

// ProtectedProfile is private-parent-only commissioning after verified
// enrollment; no raw grant or private material is returned.
func (s *DesktopControlSession) ProtectedProfile() (DesktopControlProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.client == nil || s.server.Commissioning == nil || s.route.Device.ID == ([32]byte{}) {
		return DesktopControlProfile{}, authority.ErrNotReady
	}
	if err := s.checkProofLocked(); err != nil {
		return DesktopControlProfile{}, err
	}
	device, err := s.runtime.Identity()
	if err != nil || device != s.route.Device {
		return DesktopControlProfile{}, authority.ErrBindingMismatch
	}
	source := *s.server.Commissioning
	source.Certificate = append([]byte(nil), source.Certificate...)
	source.Route.Intent.Canonical = append([]byte(nil), source.Route.Intent.Canonical...)
	source.Route.Intent.TargetEdges = append([]string(nil), source.Route.Intent.TargetEdges...)
	return DesktopControlProfile{Source: source, ProofPin: s.proof.public, Device: device}, nil
}

// OpenDesktopControlSession is an explicit protected synthetic-lab reopen.
// Trusted public commissioning must come from the private parent, not the
// restored directory. A new grant is never reconstructed from disk.
func OpenDesktopControlSession(ctx context.Context, dir string, trusted DesktopControlProfile) (*DesktopControlSession, error) {
	if ctx == nil || ctx.Err() != nil || trusted.Device.ID == ([32]byte{}) || sha256.Sum256(trusted.ProofPin[:]) != [32]byte(trusted.Source.Route.Key.ProofThumbprint) {
		return nil, authority.ErrBindingMismatch
	}
	proof, err := openDesktopControlProof(dir, trusted.ProofPin)
	if err != nil {
		return nil, err
	}
	complete := false
	defer func() {
		if !complete {
			clear(proof.private)
		}
	}()
	route := trusted.Source.Route
	deviceProfile, err := authority.OpenDesktopLabSoftwareIdentity(ctx, filepath.Join(dir, "desktop-device"), route.Key.SourceOperator, route.Key.Profile, fixture.DesktopLabNow())
	if err != nil {
		return nil, err
	}
	device, found, err := deviceProfile.Store.Load(ctx)
	if err != nil || !found || device != trusted.Device {
		return nil, authority.ErrBindingMismatch
	}
	server, err := fixture.OpenDesktopLab(dir, trusted.Source)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !complete {
			server.Close()
		}
	}()
	route, err = server.Operator.EnrolledRoute()
	if err != nil || route.Device != device {
		return nil, authority.ErrBindingMismatch
	}
	cfg := desktopRuntimeConfig(server, deviceProfile.Signer, deviceProfile.Store)
	runtime, err := authority.NewHTTPClientRuntime(cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !complete {
			_ = runtime.Close()
		}
	}()
	fresh := authority.FreshnessRequest{SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration, DeadlineUnix: fixture.DesktopLabNow() + 30}
	if err = runtime.StartPersisted(ctx, fresh); err != nil {
		return nil, err
	}
	client, err := NewAuthorityClientFromRuntime(ctx, runtime, fresh, server.Issuers, checkpointVerifier{claims: server.Checkpoint}, desktopSessionClock{})
	if err != nil {
		return nil, err
	}
	complete = true
	return &DesktopControlSession{server: server, runtime: runtime, client: client, proof: proof, proofCheck: desktopProofCheck(dir, trusted.ProofPin, proof), route: route, paired: true}, nil
}
