//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"sync"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Shared frozen RouteGrant construction with an opaque, pinned source issuer.
// Key export is not required; verify the produced signature before returning.
func signCommissionedRouteGrant(ctx context.Context, input DemoRouteGrantInput, signer crypto.Signer, pin [32]byte) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || isNilDependency(signer) || pin == ([32]byte{}) || len(input.KID) < 1 || len(input.KID) > 64 || input.NotBefore == 0 || input.NotBefore >= input.Intent.ExpiresAt || input.Intent.ExpiresAt-input.NotBefore > maxRouteGrantLifetime {
		return nil, ErrInvalidAuthority
	}
	if k, ok := signer.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, ErrInvalidAuthority
	}
	pub, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || [32]byte(pub) != pin {
		return nil, ErrBindingMismatch
	}
	return encodeDemoRouteGrant(input, func(structure []byte) ([]byte, error) {
		sig, e := signer.Sign(rand.Reader, structure, crypto.Hash(0))
		if e != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pin[:], structure, sig) {
			return nil, ErrSignatureFailure
		}
		return sig, nil
	})
}

// Commissioned source control plane. The bounded control mutex serializes
// source mutations, never application forwarding. Anchor provider I/O
// happens outside the durable source-state/floor locks.
type commissionedSourceAuthority struct {
	control      sync.Mutex
	store        *desktopMultiPolicyStore
	route        AcquireRequest
	issuer       crypto.Signer
	issuerPin    [32]byte
	kid          []byte
	trust        commissionedRetentionTrust
	head         retentionAnchorHead
	now          func() uint64
	blocked      bool
	proofs       map[[32]byte]ProofKeyThumbprint
	evidence     map[[32]byte]commissionedRequestEvidence
	profile      wirepeer.RoadmapAuthorityV3Profile
	gatewayFloor wirepeer.RoadmapACPRetentionFloorV2
	bindings     map[[32]byte]wirepeer.RoadmapAuthorityV3Row
}
type commissionedRequestEvidence struct {
	Digest  [32]byte
	Request VerifiedACPRequest
}

var _ SourceOperatorAuthority = (*commissionedSourceAuthority)(nil)
var _ ACPRequestKeyResolver = (*commissionedSourceAuthority)(nil)

func newCommissionedSourceAuthority(ctx context.Context, store *desktopMultiPolicyStore, route AcquireRequest, issuer crypto.Signer, issuerPin [32]byte, kid []byte, anchor *retentionAnchor, expected [32]byte, anchorClock retentionClockProvider, now func() uint64) (*commissionedSourceAuthority, error) {
	if anchor == nil || anchorClock == nil {
		return nil, ErrInvalidAuthority
	}
	return newCommissionedSourceAuthorityWithTrust(ctx, store, route, issuer, issuerPin, kid, localCommissionedRetentionTrust{anchor, anchorClock}, expected, now)
}

func newCommissionedSourceAuthorityWithTrust(ctx context.Context, store *desktopMultiPolicyStore, route AcquireRequest, issuer crypto.Signer, issuerPin [32]byte, kid []byte, trust commissionedRetentionTrust, expected [32]byte, now func() uint64) (*commissionedSourceAuthority, error) {

	if ctx == nil || ctx.Err() != nil || store == nil || store.desktopPolicyStore == nil || isNilDependency(issuer) || issuerPin == ([32]byte{}) || len(kid) < 1 || len(kid) > 64 || isNilDependency(trust) || expected == ([32]byte{}) || now == nil || route.Key.AuthorityGeneration == 0 {
		return nil, ErrInvalidAuthority
	}
	if k, ok := issuer.(ed25519.PrivateKey); ok && len(k) != ed25519.PrivateKeySize {
		return nil, ErrInvalidAuthority
	}
	pub, ok := issuer.Public().(ed25519.PublicKey)
	if !ok || len(pub) != 32 || [32]byte(pub) != issuerPin || issuerPin == store.pin {
		return nil, ErrBindingMismatch
	}
	cfg := trust.configuration()
	check, e := newDesktopMultiPolicyStore(filepath.Dir(store.statePath), filepath.Dir(store.floor.path), route, store.pin, store.signer)
	if e != nil || check.scope != store.scope || cfg.Scope != store.scope || cfg.SourcePin != store.pin || cfg.SourceOperator != route.Key.SourceOperator || cfg.Profile != route.Key.Profile {
		return nil, ErrBindingMismatch
	}
	f, e := store.floor.Load(ctx, store.floor.sourceOperator, store.floor.profile)
	if e != nil {
		return nil, e
	}
	fresh, e := queryRetentionReadback(ctx, cfg, f, expected, trust.readback)
	if e != nil || fresh.SourceRevision != f.Generation || fresh.SourceCheckpoint != f.Checkpoint {
		return nil, ErrFloorInvalid
	}
	head, e := trust.current(ctx, f, expected)
	if e != nil || head.Body.SourceRevision != f.Generation || head.Body.SourceCheckpoint != f.Checkpoint {
		return nil, ErrFloorInvalid
	}
	return &commissionedSourceAuthority{store: store, route: cloneACPServerAcquire(route), issuer: issuer, issuerPin: issuerPin, kid: bytes.Clone(kid), trust: trust, head: head, now: now, proofs: make(map[[32]byte]ProofKeyThumbprint, desktopMultiPolicyCapacity), evidence: make(map[[32]byte]commissionedRequestEvidence, desktopMultiPolicyCapacity)}, nil
}

func (o *commissionedSourceAuthority) fail(e error) error { o.blocked = true; return e }
func (o *commissionedSourceAuthority) currentHeadLocked(ctx context.Context) error {
	if o.blocked {
		return ErrFloorInvalid
	}
	f, e := o.store.floor.Load(ctx, o.store.floor.sourceOperator, o.store.floor.profile)
	if e != nil {
		return o.fail(e)
	}
	h, e := o.trust.current(ctx, f, o.head.Pin)
	if e != nil || h.Body.SourceRevision != f.Generation || h.Body.SourceCheckpoint != f.Checkpoint {
		return o.fail(ErrFloorInvalid)
	}
	return nil
}
func (o *commissionedSourceAuthority) syncHeadLocked(ctx context.Context, expected AuthorityGeneration) (retentionAnchorHead, error) {
	var zero retentionAnchorHead
	if o.blocked {
		return zero, ErrFloorInvalid
	}
	f, e := o.store.floor.Load(ctx, o.store.floor.sourceOperator, o.store.floor.profile)
	if e != nil || f.Generation != expected {
		return zero, o.fail(ErrFloorInvalid)
	}
	if f.Generation == o.head.Body.SourceRevision {
		if f.Checkpoint != o.head.Body.SourceCheckpoint {
			return zero, o.fail(ErrFloorInvalid)
		}
		if e = o.currentHeadLocked(ctx); e != nil {
			return zero, e
		}
		return o.head, nil
	}
	// Every durable mutation is observed individually; no head repair or
	// skipping an unanchored source transition after a failure.
	if f.Generation != o.head.Body.SourceRevision+1 {
		return zero, o.fail(ErrFloorInvalid)
	}
	head, e := o.trust.advance(ctx, o.head.Pin, f)
	if e != nil {
		return zero, o.fail(e)
	}
	o.head = head
	if e = o.currentHeadLocked(ctx); e != nil {
		return zero, e
	}
	return head, nil
}
func (o *commissionedSourceAuthority) syncHead(ctx context.Context, expected AuthorityGeneration) (retentionAnchorHead, error) {
	o.control.Lock()
	defer o.control.Unlock()
	return o.syncHeadLocked(ctx, expected)
}

// Authentication lookup observes time and may advance the durable source floor.
// Keep that mutation on the same anchored control path as authorization;
// a raw store resolver could advance the source behind the pinned head.
func (o *commissionedSourceAuthority) ResolveDeviceACPRequestKey(ctx context.Context, kid []byte, requestedAt uint64) (DeviceACPRequestKey, error) {
	if o == nil || ctx == nil || ctx.Err() != nil || len(kid) != 32 || requestedAt == 0 {
		return DeviceACPRequestKey{}, ErrUnknownIdentity
	}
	o.control.Lock()
	defer o.control.Unlock()
	if e := o.currentHeadLocked(ctx); e != nil {
		return DeviceACPRequestKey{}, e
	}
	at := o.now()
	if at < requestedAt {
		return DeviceACPRequestKey{}, o.fail(ErrFloorInvalid)
	}
	state, e := o.store.observe(ctx, at)
	if e != nil {
		return DeviceACPRequestKey{}, o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, state.Revision); e != nil {
		return DeviceACPRequestKey{}, e
	}
	key, e := resolveDesktopMultiACPRequestKey(state, kid, at)
	if e != nil {
		return DeviceACPRequestKey{}, e
	}
	if !validDeviceACPRequestKey(key, kid, requestedAt) {
		return DeviceACPRequestKey{}, ErrUnknownIdentity
	}
	return key, nil
}

func (o *commissionedSourceAuthority) CurrentAuthorityGeneration(ctx context.Context, source, profile string) (AuthorityGeneration, error) {
	if o == nil || ctx == nil || ctx.Err() != nil || source != o.route.Key.SourceOperator || profile != o.route.Key.Profile {
		return 0, ErrBindingMismatch
	}
	o.control.Lock()
	defer o.control.Unlock()
	if e := o.currentHeadLocked(ctx); e != nil {
		return 0, e
	}
	return o.route.Key.AuthorityGeneration, nil
}
func (o *commissionedSourceAuthority) requestEvidence(owner, digest [32]byte) (VerifiedACPRequest, error) {
	o.control.Lock()
	defer o.control.Unlock()
	v, ok := o.evidence[owner]
	if o.blocked || !ok || v.Digest != digest {
		return VerifiedACPRequest{}, ErrBindingMismatch
	}
	out := v.Request
	if a, ok := out.Acquire(); ok {
		out.acquire = &a
	}
	if r, ok := out.Renew(); ok {
		out.renew = &r
	}
	return out, nil
}

func (o *commissionedSourceAuthority) DecideAuthority(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
	denied := ACPDecision{Status: ACPResultStatusPolicyDenied, AuthorityGeneration: req.AuthorityGeneration()}
	if o == nil || ctx == nil || ctx.Err() != nil {
		return ACPDecision{}, ErrInvalidAuthority
	}
	o.control.Lock()
	defer o.control.Unlock()
	if e := o.currentHeadLocked(ctx); e != nil {
		return ACPDecision{}, e
	}
	input, ok := req.Acquire()
	renewal, renewing := req.Renew()
	if renewing {
		input, ok = renewal.AcquireRequest, true
	}
	at := o.now()
	if !ok || (!renewing && req.Operation() != ACPOperationAcquire) || (renewing && req.Operation() != ACPOperationRenew) || req.Digest() == ([32]byte{}) || req.RequestID() == (RequestID{}) || req.RequestID() != input.RequestID || req.DeadlineUnix() != input.DeadlineUnix || at >= req.DeadlineUnix() || req.SourceOperator() != o.route.Key.SourceOperator || req.Profile() != o.route.Key.Profile || req.AuthorityGeneration() != o.route.Key.AuthorityGeneration || req.DeviceID() != input.Device.ID || req.DeviceGeneration() != input.Device.CredentialGeneration || input.Key.DeviceID != req.DeviceID() || input.Key.DeviceGeneration != req.DeviceGeneration() || !commissionedRouteMatches(o.route, input) || input.Intent.ExpiresAt <= at || input.Intent.ExpiresAt-at > desktopMultiShortGrantSeconds {
		return denied, nil
	}
	if _, e := validateAcquireRequest(input, Limits{MaxRequestBytes: maxACPAcquireRequestBodySize, MaxServiceIdentityBytes: 64}); e != nil {
		return denied, nil
	}
	state, e := o.store.observe(ctx, at)
	if e != nil {
		return ACPDecision{}, o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, state.Revision); e != nil {
		return ACPDecision{}, e
	}
	id := req.DeviceID()
	oldProof, proofFound := o.proofs[id]
	var generation uint64
	for _, row := range state.Rows {
		if row.Device != input.Device || row.RevokeIntent || row.Prepared != nil || at < row.Device.CredentialNotBefore || at >= row.Device.CredentialExpiresAt || at >= row.EntitlementUntil || input.Intent.ExpiresAt > row.EntitlementUntil || input.Intent.ExpiresAt > row.Device.CredentialExpiresAt {
			continue
		}
		if renewing {
			if !proofFound || oldProof != input.Key.ProofThumbprint || row.Phase != desktopPolicyIssued || row.GrantDigest != [32]byte(renewal.PreviousGrant) || at >= row.IssuedUntil || input.Intent.ExpiresAt <= row.IssuedUntil {
				continue
			}
			generation = row.effectiveLeaseGeneration()
		} else {
			if proofFound || len(o.proofs) >= desktopMultiPolicyCapacity || row.Phase != desktopPolicyAllowed || row.GrantDigest != ([32]byte{}) {
				continue
			}
			generation = 1
		}
		break
	}
	if generation == 0 || (renewing && generation >= desktopMultiMaxLeaseGeneration) {
		return denied, nil
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return ACPDecision{}, e
	}
	wire, e := signCommissionedRouteGrant(ctx, DemoRouteGrantInput{Key: input.Key, Intent: input.Intent, NotBefore: at, Nonce: nonce, KID: o.kid}, o.issuer, o.issuerPin)
	if e != nil {
		return ACPDecision{}, e
	}
	sign1, e := parseRouteGrantSign1(wire)
	if e != nil || !bytes.Equal(sign1.kid, o.kid) || sign1.verify(o.issuerPin) != nil {
		return ACPDecision{}, ErrSignatureFailure
	}
	value, e := decodeCBORExact(sign1.payload, defaultCBORLimits())
	fields, ok := value.(map[uint64]any)
	if e != nil || !ok || fields[0] != uint64(1) || verifyRouteGrantFields(fields, VerificationContext{Key: input.Key, Intent: input.Intent, NowUnix: at}) != nil {
		return ACPDecision{}, ErrBindingMismatch
	}
	digest := sha256.Sum256(wire)
	if renewing {
		state, e = o.store.prepareSuccessor(ctx, state.Revision, at, id, [32]byte(renewal.PreviousGrant), digest, generation, input.Intent.ExpiresAt)
	} else {
		state, e = o.store.recordIssued(ctx, state.Revision, at, id, digest, input.Intent.ExpiresAt)
	}
	// A failed or ambiguous store/anchor write can leave a durable issued
	// or prepared lineage. Fence this source until explicit recovery; never
	// return the candidate or retry the operation as a new grant.
	if e != nil {
		return ACPDecision{}, o.fail(e)
	}
	if _, e = o.syncHeadLocked(ctx, state.Revision); e != nil {
		return ACPDecision{}, e
	}
	o.proofs[id] = input.Key.ProofThumbprint
	o.evidence[id] = commissionedRequestEvidence{Digest: digest, Request: req}
	return ACPDecision{Status: ACPResultStatusSuccess, AuthorityGeneration: req.AuthorityGeneration(), Artifact: wire}, nil
}
