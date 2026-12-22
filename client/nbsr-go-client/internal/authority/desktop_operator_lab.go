//go:build roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// desktopOperatorLab is the single-device, single-route authority policy
// behind a local operator command dispatcher. The optional durable lab store
// anchors the same state transitions; this is not production RBAC. Only an already authenticated local operator may dispatch
// commands; no client HTTP path refers to this dispatcher.
// An actual enrollment result, not a client-supplied claimed identity, binds C.
type desktopOperatorLab struct {
	mu                   sync.Mutex
	gate                 *desktopBootstrapLab
	enrollment           InitialEnrollmentService
	authority            SourceOperatorAuthority
	route                AcquireRequest
	now                  func() uint64
	state                desktopPolicySnapshot
	store                *desktopPolicyStore
	closed, runtimeBound bool
}

func newDesktopOperatorLab(route AcquireRequest, now func() uint64, enrollment InitialEnrollmentService, authority SourceOperatorAuthority) (*desktopOperatorLab, error) {
	if now == nil || isNilDependency(enrollment) || isNilDependency(authority) || !validTextID(route.Intent.ServiceIdentity) {
		return nil, ErrInvalidAuthority
	}
	o := &desktopOperatorLab{enrollment: enrollment, authority: authority, route: cloneACPServerAcquire(route), now: now, state: desktopPolicySnapshot{Revision: 1, Phase: desktopPolicyUnregistered}}
	gate, err := newDesktopBootstrapLab(route.Key.SourceOperator, route.Key.Profile, now, o)
	if err != nil {
		return nil, err
	}
	o.gate = gate
	return o, nil
}

func newDurableDesktopOperatorLab(route AcquireRequest, now func() uint64, enrollment InitialEnrollmentService, authority SourceOperatorAuthority, store *desktopPolicyStore, state desktopPolicySnapshot) (*desktopOperatorLab, error) {
	if store == nil {
		return nil, ErrInvalidAuthority
	}
	wire, err := json.Marshal(route)
	if err != nil || sha256.Sum256(wire) != store.scope {
		return nil, ErrBindingMismatch
	}
	current, err := store.load(context.Background())
	if err != nil || current != state || state.Phase == desktopPolicyAllowed || state.Phase == desktopPolicyIssued {
		return nil, ErrFloorInvalid
	}
	o, err := newDesktopOperatorLab(route, now, enrollment, authority)
	if err != nil {
		return nil, err
	}
	o.store, o.state = store, state
	o.bindEnrollmentLocked()
	if state.Device != (identity.DeviceIdentity{}) {
		o.gate.withdraw()
	}
	return o, nil
}

func (o *desktopOperatorLab) bindEnrollmentLocked() {
	o.route.Device = copyDeviceIdentity(o.state.Device)
	o.route.Key.DeviceID = o.state.Device.ID
	o.route.Key.DeviceGeneration = o.state.Device.CredentialGeneration
}

func (o *desktopOperatorLab) checkStoredLocked(ctx context.Context) error {
	if o.closed {
		return ErrClosed
	}
	if o.store != nil {
		current, err := o.store.load(ctx)
		if err != nil || current != o.state {
			o.closed = true
			return ErrFloorInvalid
		}
	}
	return nil
}

func (o *desktopOperatorLab) commitLocked(ctx context.Context, next desktopPolicySnapshot) error {
	if err := o.checkStoredLocked(ctx); err != nil {
		return err
	}
	if o.store != nil {
		committed, err := o.store.advance(ctx, o.state, next)
		if err != nil {
			o.closed = true
			return err
		}
		next = committed
	} else {
		next.Revision = o.state.Revision + 1
	}
	o.state = next
	o.bindEnrollmentLocked()
	return nil
}

// Registered identity is distinct from a service grant. A revoked grant still
// permits the known device to obtain a signed denial/freshness response; no
// old grant or admission is reconstructed from this public-key lookup.
func (o *desktopOperatorLab) ResolveDeviceACPRequestKey(ctx context.Context, kid []byte, now uint64) (DeviceACPRequestKey, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.store == nil || o.checkStoredLocked(ctx) != nil {
		return DeviceACPRequestKey{}, ErrUnknownIdentity
	}
	d := o.state.Device
	if d == (identity.DeviceIdentity{}) || !bytes.Equal(kid, d.SigningKey.ID[:]) || validateEnrollmentDeviceIdentityTemporal(d, now) != nil {
		return DeviceACPRequestKey{}, ErrUnknownIdentity
	}
	return DeviceACPRequestKey{KID: d.SigningKey.ID, PublicKey: o.state.PublicKey, Purpose: d.SigningKey.Purpose, Thumbprint: d.SigningKey.Thumbprint, KeyGeneration: d.SigningKey.Generation, DeviceID: d.ID, CredentialGeneration: d.CredentialGeneration, CredentialNotBefore: d.CredentialNotBefore, CredentialExpiresAt: d.CredentialExpiresAt, SourceOperator: d.SourceOperatorID, NotBefore: d.CredentialNotBefore, ExpiresAt: d.CredentialExpiresAt}, nil
}

func (o *desktopOperatorLab) DecideInitialEnrollment(ctx context.Context, auth BootstrapAuthorization, req VerifiedEnrollmentRequest) (EnrollmentDecision, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.checkStoredLocked(ctx) != nil || o.state.Phase != desktopPolicyUnregistered {
		return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
	}
	result, err := o.enrollment.DecideInitialEnrollment(ctx, auth, req)
	if err != nil || result.Status != EnrollmentStatusAccepted {
		return result, err
	}
	if result.DeviceIdentity == nil || validateEnrollmentResultBinding(req.Payload(), *result.DeviceIdentity) != nil || validateEnrollmentDeviceIdentityTemporal(*result.DeviceIdentity, o.now()) != nil {
		return EnrollmentDecision{Status: EnrollmentStatusRejected}, nil
	}
	next := o.state
	next.Phase = desktopPolicyEnrolled
	next.Device = copyDeviceIdentity(*result.DeviceIdentity)
	next.PublicKey = req.Payload().DeviceSigningKey.PublicKey
	if err = o.commitLocked(ctx, next); err != nil {
		return EnrollmentDecision{}, err
	}
	return result, nil
}

func (o *desktopOperatorLab) CurrentAuthorityGeneration(ctx context.Context, source, profile string) (AuthorityGeneration, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.checkStoredLocked(ctx); err != nil {
		return 0, err
	}
	return o.authority.CurrentAuthorityGeneration(ctx, source, profile)
}

func (o *desktopOperatorLab) DecideAuthority(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	denied := ACPDecision{Status: ACPResultStatusPolicyDenied, AuthorityGeneration: req.AuthorityGeneration()}
	if o.checkStoredLocked(ctx) != nil || o.state.Device == (identity.DeviceIdentity{}) || req.DeviceID() != o.state.Device.ID || req.DeviceGeneration() != o.state.Device.CredentialGeneration || req.SourceOperator() != o.route.Key.SourceOperator || req.Profile() != o.route.Key.Profile || validateEnrollmentDeviceIdentityTemporal(o.state.Device, o.now()) != nil {
		return denied, nil
	}
	if req.Operation() == ACPOperationFreshness {
		return o.authority.DecideAuthority(ctx, req)
	}
	// This bounded fixture permits only one initial issued grant, not a renewal
	// or generic service policy. The exact gateway grant digest is recorded.
	input, ok := req.Acquire()
	if !ok || o.state.Phase != desktopPolicyAllowed || input.Key != o.route.Key || input.Device != o.state.Device || !reflect.DeepEqual(input.Intent, o.route.Intent) {
		return denied, nil
	}
	result, err := o.authority.DecideAuthority(ctx, req)
	if err != nil {
		return result, err
	}
	if result.Status == ACPResultStatusSuccess {
		if len(result.Artifact) == 0 {
			return ACPDecision{}, ErrBindingMismatch
		}
		next := o.state
		next.Phase = desktopPolicyIssued
		next.GrantDigest = sha256.Sum256(result.Artifact)
		if err = o.commitLocked(ctx, next); err != nil {
			return ACPDecision{}, err
		}
	}
	return result, nil
}

// Commands share the current authorized operator shell vocabulary. A code
// alone is insufficient: the fingerprint must be obtained independently from
// the client. Never return or log the pairing code or private keys.
func (o *desktopOperatorLab) dispatch(words []string) (string, error) {
	ctx := context.Background()
	// Do not hold the operator mutex while acquiring the bootstrap gate lock.
	o.mu.Lock()
	err := o.checkStoredLocked(ctx)
	o.mu.Unlock()
	if err != nil {
		return "", err
	}
	if len(words) == 1 && words[0] == "pending" {
		o.gate.mu.Lock()
		defer o.gate.mu.Unlock()
		now, ok := o.gate.readNowLocked()
		if !ok || !o.gate.pending || o.gate.approved || o.gate.withdrawn || now >= o.gate.expires {
			return "No pending device.", nil
		}
		return fmt.Sprintf("C pending fingerprint=%x", o.gate.fingerprint), nil
	}
	if len(words) == 4 && words[0] == "approve" && words[1] == "C" {
		raw, err := hex.DecodeString(words[3])
		if err != nil || len(raw) != 32 {
			return "", ErrBootstrapUnauthorized
		}
		var fingerprint [32]byte
		copy(fingerprint[:], raw)
		if err = o.gate.approve(words[2], fingerprint); err != nil {
			return "", err
		}
		return "C approved. No application access yet.", nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.checkStoredLocked(ctx); err != nil {
		return "", err
	}
	if len(words) == 1 && words[0] == "status" {
		switch o.state.Phase {
		case desktopPolicyRevoked:
			if o.state.GrantDigest == ([32]byte{}) {
				return "C revoked; no grant was issued.", nil
			}
			return "C revoked; gateway acknowledged.", nil
		case desktopPolicyRevoking:
			return "C gateway revocation pending; new grants denied.", nil
		case desktopPolicyAllowed, desktopPolicyIssued:
			return "C permitted for one lab service.", nil
		case desktopPolicyEnrolled:
			return "C enrolled without access.", nil
		default:
			return "C not enrolled.", nil
		}
	}
	if len(words) == 3 && words[0] == "grant" && words[1] == "C" && words[2] == o.route.Intent.ServiceIdentity && o.state.Phase == desktopPolicyEnrolled && validateEnrollmentDeviceIdentityTemporal(o.state.Device, o.now()) == nil {
		next := o.state
		next.Phase = desktopPolicyAllowed
		if err := o.commitLocked(ctx, next); err != nil {
			return "", err
		}
		return "C permitted for the commissioned service.", nil
	}
	if len(words) == 2 && words[0] == "revoke" && words[1] == "C" {
		next := o.state
		switch o.state.Phase {
		case desktopPolicyAllowed:
			next.Phase = desktopPolicyRevoked
			if err := o.commitLocked(ctx, next); err != nil {
				return "", err
			}
			return "C new grants denied; no grant was issued.", nil
		case desktopPolicyIssued:
			next.Phase = desktopPolicyRevoking
			if err := o.commitLocked(ctx, next); err != nil {
				return "", err
			}
			return "C new grants denied; gateway acknowledgement pending.", nil
		}
	}

	return "", ErrPolicyDenied
}

func (o *desktopOperatorLab) pendingRevocation(target [32]byte) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.checkStoredLocked(context.Background()) == nil && o.state.Phase == desktopPolicyRevoking && target != ([32]byte{}) && target == o.state.GrantDigest
}

// Receipt is supplied only by the owned gateway control path after its signed
// selective-revocation confirmation. A new grant is denied even if delivery
// fails, while active termination is not claimed absent the receipt.
func (o *desktopOperatorLab) confirmRevocation(target [32]byte) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	ctx := context.Background()
	if o.checkStoredLocked(ctx) != nil || o.state.Phase != desktopPolicyRevoking || target == ([32]byte{}) || target != o.state.GrantDigest {
		return ErrBindingMismatch
	}
	next := o.state
	next.Phase = desktopPolicyRevoked
	return o.commitLocked(ctx, next)
}
