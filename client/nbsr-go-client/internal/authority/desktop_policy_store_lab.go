//go:build roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

const desktopPolicyMaxBytes = 16 << 10
const desktopPolicyDomain = "NBSR-DESKTOP-LAB-POLICY-ANCHOR-v1\x00"

type desktopPolicyPhase string

const (
	desktopPolicyUnregistered desktopPolicyPhase = "unregistered"
	desktopPolicyEnrolled     desktopPolicyPhase = "enrolled"
	desktopPolicyAllowed      desktopPolicyPhase = "approved-grant"
	desktopPolicyIssued       desktopPolicyPhase = "issued"
	desktopPolicyRevoking     desktopPolicyPhase = "revocation-pending"
	desktopPolicyRevoked      desktopPolicyPhase = "revoked"
)

// This is the independently anchored, one-device lab policy snapshot, not a
// protocol grant or a gateway admission checkpoint. No private key or raw grant
// is stored here. The immutable commissioning route is separately pinned.
type desktopPolicySnapshot struct {
	Revision         AuthorityGeneration
	Scope            [32]byte
	Phase            desktopPolicyPhase
	Device           identity.DeviceIdentity
	PublicKey        [32]byte
	GrantDigest      [32]byte
	EntitlementStart uint64 `json:",omitempty"`
	EntitlementUntil uint64 `json:",omitempty"`
}

type desktopPolicyStore struct {
	statePath string
	floor     singleScopeFloorFile
	scope     [32]byte
	pin       [32]byte
	signer    crypto.Signer
}

func desktopPolicyRootSeparated(a, b string) bool {
	below := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))))
	}
	return !below(a, b) && !below(b, a)
}

func newDesktopPolicyStore(stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer) (*desktopPolicyStore, error) {
	if !filepath.IsAbs(stateDir) || !filepath.IsAbs(anchorDir) || filepath.Clean(stateDir) != stateDir || filepath.Clean(anchorDir) != anchorDir || !desktopPolicyRootSeparated(stateDir, anchorDir) || isNilDependency(signer) || pin == ([32]byte{}) || !validTextID(route.Key.SourceOperator) || !validTextID(route.Key.Profile) || !validTextID(route.Intent.ServiceIdentity) || route.Device != (identity.DeviceIdentity{}) || route.Key.DeviceID != ([32]byte{}) || route.Key.DeviceGeneration != 0 {
		return nil, ErrInvalidAuthority
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || !bytes.Equal(public, pin[:]) {
		return nil, ErrBindingMismatch
	}
	routeBytes, err := json.Marshal(route)
	if err != nil || len(routeBytes) > desktopPolicyMaxBytes {
		return nil, ErrInvalidAuthority
	}
	return &desktopPolicyStore{statePath: filepath.Join(stateDir, "desktop-policy.json"), floor: singleScopeFloorFile{path: filepath.Join(anchorDir, "desktop-policy-floor.json"), sourceOperator: route.Key.SourceOperator, profile: route.Key.Profile}, scope: sha256.Sum256(routeBytes), pin: pin, signer: signer}, nil
}

func (s *desktopPolicyStore) withStateLock(ctx context.Context, use func() error) (result error) {
	if s == nil || ctx == nil {
		return ErrInvalidAuthority
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if validateLocalOperatorDirectory(filepath.Dir(s.statePath)) != nil || validateLocalOperatorDirectory(filepath.Dir(s.floor.path)) != nil {
		return ErrStoragePathRejected
	}
	if _, err := validateIdempotencyStorePath(s.statePath); err != nil {
		return err
	}
	if _, err := validateIdempotencyStorePath(s.floor.path); err != nil {
		return err
	}
	lockPath, err := validateIdempotencyStorePath(s.statePath + ".lock")
	if err != nil {
		return err
	}
	lock, err := acquireIdempotencyFileLock(lockPath)
	if err != nil {
		return err
	}
	defer func() {
		if err := lock.Close(); result == nil {
			result = err
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	return use()
}

func (s *desktopPolicyStore) valid(state desktopPolicySnapshot) bool {
	if state.Revision == 0 || state.Scope != s.scope || !validDesktopEntitlement(state.EntitlementStart, state.EntitlementUntil) {
		return false
	}
	if state.Phase == desktopPolicyUnregistered {
		return state.Device == (identity.DeviceIdentity{}) && state.PublicKey == ([32]byte{}) && state.GrantDigest == ([32]byte{}) && state.EntitlementUntil == 0
	}
	if validateEnrollmentDeviceIdentity(state.Device) != nil || state.Device.SourceOperatorID != s.floor.sourceOperator || state.Device.CredentialGeneration != state.Device.SigningKey.Generation || state.PublicKey == ([32]byte{}) || sha256.Sum256(state.PublicKey[:]) != state.Device.SigningKey.Thumbprint {
		return false
	}
	switch state.Phase {
	case desktopPolicyEnrolled:
		return state.GrantDigest == ([32]byte{}) && state.EntitlementUntil == 0
	case desktopPolicyAllowed:
		return state.GrantDigest == ([32]byte{})
	case desktopPolicyIssued, desktopPolicyRevoking:
		return state.GrantDigest != ([32]byte{})
	case desktopPolicyRevoked:
		return true
	default:
		return false
	}
}

func (s *desktopPolicyStore) transition(current, next desktopPolicySnapshot) bool {
	if !s.valid(current) || !s.valid(next) || next.Revision != current.Revision || current.Revision >= ^AuthorityGeneration(0)-1 {
		return false
	}
	if current.Phase != desktopPolicyUnregistered && (current.Device != next.Device || current.PublicKey != next.PublicKey) {
		return false
	}
	if current.GrantDigest != ([32]byte{}) && next.GrantDigest != current.GrantDigest {
		return false
	}
	// The explicit deadline is established only by an enrolled->allowed
	// transition; restart withdrawal clears it, never extends it.
	sameEntitlement := current.EntitlementStart == next.EntitlementStart && current.EntitlementUntil == next.EntitlementUntil
	if current.Phase != desktopPolicyEnrolled && !(current.Phase == desktopPolicyAllowed && next.Phase == desktopPolicyEnrolled) && !sameEntitlement {
		return false
	}
	switch current.Phase {
	case desktopPolicyUnregistered:
		return next.Phase == desktopPolicyEnrolled
	case desktopPolicyEnrolled:
		return next.Phase == desktopPolicyAllowed
	case desktopPolicyAllowed:
		return next.Phase == desktopPolicyEnrolled || next.Phase == desktopPolicyIssued || (next.Phase == desktopPolicyRevoked && next.GrantDigest == ([32]byte{}))
	case desktopPolicyIssued:
		return next.Phase == desktopPolicyRevoking
	case desktopPolicyRevoking:
		return next.Phase == desktopPolicyRevoked
	default:
		return false
	}
}

func (s *desktopPolicyStore) anchorMessage(revision AuthorityGeneration, digest CheckpointDigest) []byte {
	m := append([]byte(desktopPolicyDomain), s.scope[:]...)
	m = append(m, digest[:]...)
	return binary.BigEndian.AppendUint64(m, uint64(revision))
}

func (s *desktopPolicyStore) write(ctx context.Context, state desktopPolicySnapshot, anchorPath string) error {
	if !s.valid(state) {
		return ErrInvalidAuthority
	}
	raw, err := json.Marshal(state)
	if err != nil || len(raw) > desktopPolicyMaxBytes {
		return ErrInvalidAuthority
	}
	return s.writeAnchored(ctx, state.Revision, raw, anchorPath, desktopPolicyMaxBytes)
}

func (s *desktopPolicyStore) writeAnchored(ctx context.Context, revision AuthorityGeneration, raw []byte, anchorPath string, maxBytes int) error {
	if revision == 0 || len(raw) == 0 || len(raw) > maxBytes {
		return ErrInvalidAuthority
	}
	digest := CheckpointDigest(sha256.Sum256(raw))
	message := s.anchorMessage(revision, digest)
	signature, err := s.signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(s.pin[:], message, signature) {
		return ErrInvalidAuthority
	}
	anchor, err := json.Marshal(SignedGenerationFloor{SourceOperator: s.floor.sourceOperator, Profile: s.floor.profile, Generation: revision, Checkpoint: digest, SignedEvidence: signature})
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	// A crash between these two atomic replacements leaves an inconsistent
	// pair; reopening refuses it rather than recovering an old permission.
	if err = writeIdempotencySnapshot(s.statePath, raw); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return writeIdempotencySnapshot(anchorPath, anchor)
}

func (s *desktopPolicyStore) readAnchored(anchor SignedGenerationFloor, maxBytes int) ([]byte, error) {
	path, err := validateIdempotencyStorePath(s.statePath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrFloorInvalid
	}
	raw, readErr := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	closeErr := f.Close()
	if readErr != nil || closeErr != nil || len(raw) > maxBytes || len(raw) == 0 || anchor.Checkpoint != CheckpointDigest(sha256.Sum256(raw)) || !ed25519.Verify(s.pin[:], s.anchorMessage(anchor.Generation, anchor.Checkpoint), anchor.SignedEvidence) {
		return nil, ErrFloorInvalid
	}
	return raw, nil
}

func (s *desktopPolicyStore) read(anchor SignedGenerationFloor) (desktopPolicySnapshot, error) {
	var state desktopPolicySnapshot
	raw, err := s.readAnchored(anchor, desktopPolicyMaxBytes)
	if err != nil {
		return desktopPolicySnapshot{}, err
	}
	if json.Unmarshal(raw, &state) != nil {
		return desktopPolicySnapshot{}, ErrFloorInvalid
	}
	canonical, err := json.Marshal(state)
	if err != nil || !bytes.Equal(raw, canonical) || !s.valid(state) || anchor.Generation != state.Revision {
		return desktopPolicySnapshot{}, ErrFloorInvalid
	}
	return state, nil
}
func provisionDesktopPolicyStore(ctx context.Context, stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer) (*desktopPolicyStore, desktopPolicySnapshot, error) {
	s, err := newDesktopPolicyStore(stateDir, anchorDir, route, pin, signer)
	if err != nil || ctx == nil {
		return nil, desktopPolicySnapshot{}, ErrInvalidAuthority
	}
	if err = ctx.Err(); err != nil {
		return nil, desktopPolicySnapshot{}, err
	}
	// Explicit fresh directories only. Any partial previous provisioning stays
	// terminal, not silently repaired by a new operator key or snapshot.
	if err = CreateLocalOperatorDirectory(stateDir); err != nil {
		return nil, desktopPolicySnapshot{}, err
	}
	if err = CreateLocalOperatorDirectory(anchorDir); err != nil {
		return nil, desktopPolicySnapshot{}, err
	}
	state := desktopPolicySnapshot{Revision: 1, Scope: s.scope, Phase: desktopPolicyUnregistered}
	err = s.withStateLock(ctx, func() error {
		for _, path := range []string{s.statePath, s.floor.path} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return ErrFloorInvalid
			}
		}
		return s.write(ctx, state, s.floor.path)
	})
	if err != nil {
		return nil, desktopPolicySnapshot{}, err
	}
	return s, state, nil
}

func (s *desktopPolicyStore) load(ctx context.Context) (desktopPolicySnapshot, error) {
	var state desktopPolicySnapshot
	err := s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(_ string, anchor SignedGenerationFloor) error {
			var err error
			state, err = s.read(anchor)
			return err
		})
	})
	if err != nil {
		return desktopPolicySnapshot{}, err
	}
	return state, nil
}

func (s *desktopPolicyStore) advance(ctx context.Context, expected, next desktopPolicySnapshot) (desktopPolicySnapshot, error) {
	err := s.withStateLock(ctx, func() error {
		return s.floor.withFloor(ctx, func(path string, anchor SignedGenerationFloor) error {
			current, err := s.read(anchor)
			if err != nil {
				return err
			}
			if current != expected || !s.transition(current, next) {
				return ErrPolicyDenied
			}
			next.Revision = current.Revision + 1
			return s.write(ctx, next, path)
		})
	})
	if err != nil {
		return desktopPolicySnapshot{}, err
	}
	return next, nil
}

// Startup is explicitly fail-closed. Unspent approvals require a new admin
// grant, and a previously issued grant remains pending actual gateway expiry or
// revocation acknowledgement. A source restart does not prove active termination.
func openDesktopPolicyStore(ctx context.Context, stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer) (*desktopPolicyStore, desktopPolicySnapshot, error) {
	s, err := newDesktopPolicyStore(stateDir, anchorDir, route, pin, signer)
	if err != nil {
		return nil, desktopPolicySnapshot{}, err
	}
	current, err := s.load(ctx)
	if err != nil {
		return nil, desktopPolicySnapshot{}, err
	}
	next := current
	switch current.Phase {
	case desktopPolicyAllowed:
		next.Phase = desktopPolicyEnrolled
		next.EntitlementStart, next.EntitlementUntil = 0, 0
	case desktopPolicyIssued:
		next.Phase = desktopPolicyRevoking
	}
	if next != current {
		current, err = s.advance(ctx, current, next)
		if err != nil {
			return nil, desktopPolicySnapshot{}, err
		}
	}
	return s, current, nil
}
