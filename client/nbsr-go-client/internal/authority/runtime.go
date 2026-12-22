package authority

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

type EnrollmentClient interface {
	Enroll(context.Context, EnrollmentRequestPayload) (EnrollmentResultPayload, error)
	Close() error
}

type AuthorityProviderFactory func(identity.DeviceIdentity) (AuthorityProvider, error)

type ClientRuntimeConfig struct {
	SourceOperator  string
	Profile         string
	EnrollmentStore EnrollmentStateStore
	Enrollment      EnrollmentClient
	ProviderFactory AuthorityProviderFactory
	RestartGate     *RestartGate
	NowUnix         func() uint64
}

// ClientRuntime owns the Tranche 2B control-plane lifecycle. It deliberately
// restores no RouteGrants, authority cache, Transport Sessions, Service
// Channels, Stream Credits, or Application Streams across startup/restart.
type ClientRuntime struct {
	mu sync.RWMutex

	sourceOperator  string
	profile         string
	enrollmentStore EnrollmentStateStore
	enrollment      EnrollmentClient
	providerFactory AuthorityProviderFactory
	restartGate     *RestartGate
	nowUnix         func() uint64

	identity  identity.DeviceIdentity
	provider  AuthorityProvider
	readiness atomic.Pointer[runtimeReadiness]
	closed    bool
}

// Immutable snapshot of the one enrolled identity and verified checkpoint.
// An atomic snapshot avoids holding Manager.mu while waiting for a network
// refresh that owns runtime.mu, and ensures that refresh invalidates admission.
type runtimeReadiness struct {
	device     identity.DeviceIdentity
	checkpoint VerifiedCheckpoint
	until      uint64
}

func NewClientRuntime(config ClientRuntimeConfig) (*ClientRuntime, error) {
	if !validTextID(config.SourceOperator) || !validTextID(config.Profile) ||
		isNilDependency(config.EnrollmentStore) || config.ProviderFactory == nil ||
		config.RestartGate == nil || config.NowUnix == nil {
		return nil, ErrInvalidAuthority
	}
	return &ClientRuntime{
		sourceOperator: config.SourceOperator, profile: config.Profile,
		enrollmentStore: config.EnrollmentStore, enrollment: config.Enrollment,
		providerFactory: config.ProviderFactory, restartGate: config.RestartGate, nowUnix: config.NowUnix,
	}, nil
}

func (runtime *ClientRuntime) StartPersisted(ctx context.Context, freshness FreshnessRequest) error {
	if runtime == nil || ctx == nil {
		return ErrInvalidAuthority
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if err := runtime.resetLocked(); err != nil {
		return err
	}
	state, err := LoadEnrollmentState(ctx, runtime.enrollmentStore, runtime.nowUnix())
	if err != nil {
		return err
	}
	return runtime.activateLocked(ctx, state.Identity, freshness)
}

func (runtime *ClientRuntime) StartInitial(ctx context.Context, request EnrollmentRequestPayload, freshness FreshnessRequest) error {
	if runtime == nil || ctx == nil {
		return ErrInvalidAuthority
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if err := runtime.resetLocked(); err != nil {
		return err
	}
	device, err := runtime.enrollInitialLocked(ctx, request)
	if err != nil {
		return err
	}
	return runtime.activateLocked(ctx, device, freshness)
}

// EnrollInitialOnly commits the verified device identity without activating
// authority-dependent work. A newly installed client need not predict the
// identity assigned by the operator; it must subsequently call StartPersisted
// with a freshness request scoped to that verified identity.
func (runtime *ClientRuntime) EnrollInitialOnly(ctx context.Context, request EnrollmentRequestPayload) (identity.DeviceIdentity, error) {
	if runtime == nil || ctx == nil {
		return identity.DeviceIdentity{}, ErrInvalidAuthority
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if err := runtime.resetLocked(); err != nil {
		return identity.DeviceIdentity{}, err
	}
	return runtime.enrollInitialLocked(ctx, request)
}

func (runtime *ClientRuntime) enrollInitialLocked(ctx context.Context, request EnrollmentRequestPayload) (identity.DeviceIdentity, error) {
	if isNilDependency(runtime.enrollment) {
		return identity.DeviceIdentity{}, ErrInvalidAuthority
	}
	initializer, ok := runtime.enrollmentStore.(InitialEnrollmentStateStore)
	if !ok || isNilDependency(initializer) {
		return identity.DeviceIdentity{}, ErrInvalidAuthority
	}
	payload, err := EncodeEnrollmentRequestPayload(request)
	if err != nil {
		return identity.DeviceIdentity{}, err
	}
	digest := EnrollmentRequestDigest(payload)
	device, err := initializer.Initialize(ctx, digest, func() (identity.DeviceIdentity, error) {
		result, err := runtime.enrollment.Enroll(ctx, request)
		if err != nil {
			return identity.DeviceIdentity{}, err
		}
		if err := validateEnrollmentResultPayload(result); err != nil {
			return identity.DeviceIdentity{}, err
		}
		return verifiedEnrollmentIdentity(request, result, runtime.nowUnix())
	})
	if err != nil {
		return identity.DeviceIdentity{}, err
	}
	return copyDeviceIdentity(device), nil
}

func (runtime *ClientRuntime) Restart(ctx context.Context, freshness FreshnessRequest) error {
	return runtime.StartPersisted(ctx, freshness)
}

func (runtime *ClientRuntime) Refresh(ctx context.Context, freshness FreshnessRequest) error {
	_, err := runtime.Freshness(ctx, freshness)
	return err
}

// Freshness exposes evidence only after this enrolled runtime has verified it.
// It allows the route Manager to use the same provider and identity lifecycle.
// Initial enrollment and startup activation remain explicit separate steps.
func (runtime *ClientRuntime) Freshness(ctx context.Context, freshness FreshnessRequest) (ProviderFreshness, error) {
	if runtime == nil || ctx == nil {
		return ProviderFreshness{}, ErrInvalidAuthority
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.closed || isNilDependency(runtime.provider) || runtime.identity == (identity.DeviceIdentity{}) {
		runtime.readiness.Store(nil)
		return ProviderFreshness{}, ErrNotReady
	}
	runtime.readiness.Store(nil)
	return runtime.verifyFreshnessLocked(ctx, runtime.identity, runtime.provider, freshness)
}

func (runtime *ClientRuntime) Acquire(ctx context.Context, request AcquireRequest) (ProviderGrant, error) {
	if runtime == nil || ctx == nil {
		return ProviderGrant{}, ErrInvalidAuthority
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	if !runtime.readyLocked() {
		return ProviderGrant{}, ErrNotReady
	}
	if request.Device.ID != runtime.identity.ID || request.Device.CredentialGeneration != runtime.identity.CredentialGeneration ||
		request.Key.DeviceID != runtime.identity.ID || request.Key.DeviceGeneration != runtime.identity.CredentialGeneration {
		return ProviderGrant{}, ErrBindingMismatch
	}
	return runtime.provider.Acquire(ctx, request)
}

func (runtime *ClientRuntime) Renew(ctx context.Context, request RenewRequest) (ProviderGrant, error) {
	if runtime == nil || ctx == nil {
		return ProviderGrant{}, ErrInvalidAuthority
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	if !runtime.readyLocked() {
		return ProviderGrant{}, ErrNotReady
	}
	if request.Device.ID != runtime.identity.ID || request.Device.CredentialGeneration != runtime.identity.CredentialGeneration ||
		request.Key.DeviceID != runtime.identity.ID || request.Key.DeviceGeneration != runtime.identity.CredentialGeneration {
		return ProviderGrant{}, ErrBindingMismatch
	}
	return runtime.provider.Renew(ctx, request)
}

// A stale snapshot is latched closed; only a verified refresh can publish a
// new one. CAS prevents an older reader from erasing a newly published epoch.
func (runtime *ClientRuntime) currentReadiness() *runtimeReadiness {
	state := runtime.readiness.Load()
	if state == nil {
		return nil
	}
	now := runtime.nowUnix()
	if now < state.checkpoint.issuedAt() || now >= state.until || validateEnrollmentDeviceIdentityTemporal(state.device, now) != nil {
		runtime.readiness.CompareAndSwap(state, nil)
		return nil
	}
	if runtime.readiness.Load() != state {
		return nil
	}
	return state
}

func (runtime *ClientRuntime) readyLocked() bool {
	return !runtime.closed && runtime.currentReadiness() != nil
}

// Ready reports control-plane freshness only. Route admission remains independent.
func (runtime *ClientRuntime) Ready() bool {
	if runtime == nil {
		return false
	}
	runtime.mu.RLock()
	ready := runtime.readyLocked()
	runtime.mu.RUnlock()
	return ready
}

func (runtime *ClientRuntime) Identity() (identity.DeviceIdentity, error) {
	if runtime == nil {
		return identity.DeviceIdentity{}, ErrUnknownIdentity
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	if runtime.identity == (identity.DeviceIdentity{}) {
		return identity.DeviceIdentity{}, ErrUnknownIdentity
	}
	return copyDeviceIdentity(runtime.identity), nil
}

func (runtime *ClientRuntime) Close() error {
	if runtime == nil {
		return ErrInvalidAuthority
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.closed {
		return ErrClosed
	}
	runtime.readiness.Store(nil)
	runtime.closed = true
	var first error
	if !isNilDependency(runtime.provider) {
		first = runtime.provider.Close()
		runtime.provider = nil
	}
	if !isNilDependency(runtime.enrollment) {
		if err := runtime.enrollment.Close(); first == nil {
			first = err
		}
	}
	return first
}

func (runtime *ClientRuntime) resetLocked() error {
	if runtime.closed {
		return ErrClosed
	}
	runtime.readiness.Store(nil)
	runtime.identity = identity.DeviceIdentity{}
	if !isNilDependency(runtime.provider) {
		err := runtime.provider.Close()
		runtime.provider = nil
		if err != nil && !errorsIsClosed(err) {
			return err
		}
	}
	return nil
}

func (runtime *ClientRuntime) activateLocked(ctx context.Context, device identity.DeviceIdentity, freshness FreshnessRequest) error {
	if device.SourceOperatorID != runtime.sourceOperator || freshness.SourceOperator != runtime.sourceOperator ||
		freshness.Profile != runtime.profile || freshness.DeviceID != device.ID ||
		freshness.DeviceGeneration != device.CredentialGeneration {
		return ErrBindingMismatch
	}
	provider, err := runtime.providerFactory(copyDeviceIdentity(device))
	if err != nil || isNilDependency(provider) {
		return ErrProviderUnavailable
	}
	runtime.identity = copyDeviceIdentity(device)
	runtime.provider = provider
	if _, err := runtime.verifyFreshnessLocked(ctx, device, provider, freshness); err != nil {
		_ = provider.Close()
		runtime.provider = nil
		runtime.identity = identity.DeviceIdentity{}
		return err
	}
	return nil
}

func (runtime *ClientRuntime) verifyFreshnessLocked(ctx context.Context, device identity.DeviceIdentity, provider AuthorityProvider, request FreshnessRequest) (ProviderFreshness, error) {
	runtime.readiness.Store(nil)
	if request.SourceOperator != runtime.sourceOperator || request.Profile != runtime.profile ||
		request.DeviceID != device.ID || request.DeviceGeneration != device.CredentialGeneration {
		return ProviderFreshness{}, ErrBindingMismatch
	}
	if err := validateEnrollmentDeviceIdentityTemporal(device, runtime.nowUnix()); err != nil {
		return ProviderFreshness{}, err
	}
	if err := runtime.restartGate.Load(ctx, runtime.sourceOperator, runtime.profile); err != nil {
		return ProviderFreshness{}, err
	}
	freshness, err := provider.Freshness(ctx, request)
	if err != nil {
		return ProviderFreshness{}, err
	}
	freshness, err = copyRestartFreshness(freshness)
	if err != nil {
		return ProviderFreshness{}, err
	}
	checkpoint, err := runtime.restartGate.AcceptFresh(ctx, request, freshness)
	if err != nil {
		return ProviderFreshness{}, err
	}
	now := runtime.nowUnix()
	if err := validateEnrollmentDeviceIdentityTemporal(device, now); err != nil {
		return ProviderFreshness{}, err
	}
	if now < checkpoint.issuedAt() || now >= checkpoint.FreshUntil() {
		return ProviderFreshness{}, ErrStaleFreshness
	}
	runtime.readiness.Store(&runtimeReadiness{device: copyDeviceIdentity(device), checkpoint: checkpoint, until: min(checkpoint.FreshUntil(), device.CredentialExpiresAt)})
	return freshness, nil
}

// matchManagerCheckpoint is called under Manager.mu. The independently
// verified manager checkpoint must match the same live runtime snapshot,
// including its revocation set. No runtime or network lock is taken.
func (runtime *ClientRuntime) matchManagerCheckpoint(candidate VerifiedCheckpoint, request *FreshnessRequest) error {
	state := runtime.currentReadiness()
	if state == nil {
		return ErrNotReady
	}
	if request != nil && (request.SourceOperator != runtime.sourceOperator || request.Profile != runtime.profile || request.DeviceID != state.device.ID || request.DeviceGeneration != state.device.CredentialGeneration) {
		return ErrBindingMismatch
	}
	current := state.checkpoint
	if candidate.Generation() != current.Generation() || candidate.Digest() != current.Digest() || candidate.sourceOperator() != current.sourceOperator() || candidate.profile() != current.profile() || candidate.issuedAt() != current.issuedAt() || candidate.FreshUntil() != current.FreshUntil() || !slices.Equal(candidate.revokedDigests(), current.revokedDigests()) {
		return ErrStaleFreshness
	}
	return nil
}

func errorsIsClosed(err error) bool { return errors.Is(err, ErrClosed) }
