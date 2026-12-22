package client

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"

	"nbsr.local/client/nbsr-go-client/demo/internal/bootstrap"
	democonfig "nbsr.local/client/nbsr-go-client/demo/internal/config"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
	"nbsr.local/client/nbsr-go-client/internal/session"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type StandaloneAssembly struct {
	Runtime   *Runtime
	Opener    *SecureRouteOpener
	Authority *AuthorityClient
	Sessions  *session.Manager
}

func NewStandaloneAssembly(configuration democonfig.Config, enrolled bootstrap.State, service democonfig.ServiceFixture, readiness wirepeer.Readiness) (*StandaloneAssembly, error) {
	if enrolled.Classification != bootstrap.Classification || configuration.Client.ACPEndpoint != enrolled.Endpoint || service.Classification != democonfig.DemoFixtureClassification || service.ServiceIdentity != enrolled.AcquireTemplate.Intent.ServiceIdentity || service.Transport != enrolled.AcquireTemplate.Intent.Transport || service.Port != enrolled.AcquireTemplate.Intent.Port {
		return nil, errors.New("standalone demo binding mismatch")
	}
	proof, err := NewTSProofOwner(enrolled.TSProofPrivate, uint64(enrolled.AcquireTemplate.Key.TSGeneration))
	if err != nil || authority.ProofKeyThumbprint(proof.KeyRef().Thumbprint) != enrolled.AcquireTemplate.Key.ProofThumbprint {
		return nil, session.ErrProofBinding
	}
	authorityClient, err := NewAuthorityClientFromConfig(AuthorityClientConfig{Endpoint: enrolled.Endpoint, TLSConfig: enrolled.TLSConfig, SourceOperator: enrolled.AcquireTemplate.Key.SourceOperator, Profile: enrolled.AcquireTemplate.Key.Profile, DeviceID: enrolled.AcquireTemplate.Key.DeviceID, DeviceGeneration: enrolled.AcquireTemplate.Key.DeviceGeneration, DeviceSigner: enrolled.DeviceSigner, Issuers: enrolled.Issuers, Checkpoint: enrolled.Checkpoint, NowUnix: enrolled.NowUnix})
	if err != nil {
		return nil, err
	}
	return assembleStandalone(configuration, enrolled.AcquireTemplate, service, readiness, proof, authorityClient, enrolled.RouteIssuerKID, enrolled.RouteIssuerPublic, enrolled.NowUnix, nil)
}

// EnrolledAssemblyInput carries only a locally owned runtime, a locally owned
// TS proof and public route/issuer inputs. No exported device private key or
// legacy bootstrap file is accepted by the new lab assembly path.
type EnrolledAssemblyInput struct {
	Runtime           *authority.ClientRuntime
	Freshness         authority.FreshnessRequest
	Issuers           authority.IssuerResolver
	Checkpoints       authority.CheckpointEvidenceVerifier
	Clock             authority.Clock
	Route             authority.AcquireRequest
	Proof             *TSProofOwner
	RouteIssuerKID    []byte
	RouteIssuerPublic [32]byte
}

func NewEnrolledAssembly(ctx context.Context, configuration democonfig.Config, input EnrolledAssemblyInput, service democonfig.ServiceFixture, readiness wirepeer.Readiness) (*StandaloneAssembly, error) {
	if ctx == nil || input.Runtime == nil || !input.Runtime.Ready() || input.Clock == nil {
		return nil, authority.ErrNotReady
	}
	device, err := input.Runtime.Identity()
	if err != nil {
		return nil, err
	}
	if device != input.Route.Device || device.ID != input.Route.Key.DeviceID || device.CredentialGeneration != input.Route.Key.DeviceGeneration || device.SourceOperatorID != input.Route.Key.SourceOperator || input.Route.Key.Profile != input.Freshness.Profile || input.Route.Key.SourceOperator != input.Freshness.SourceOperator {
		return nil, authority.ErrBindingMismatch
	}
	if service.Classification != democonfig.DemoFixtureClassification || service.ServiceIdentity != input.Route.Intent.ServiceIdentity || service.Transport != input.Route.Intent.Transport || service.Port != input.Route.Intent.Port {
		return nil, authority.ErrBindingMismatch
	}
	if input.Proof == nil || input.Proof.KeyRef().Generation != uint64(input.Route.Key.TSGeneration) || authority.ProofKeyThumbprint(input.Proof.KeyRef().Thumbprint) != input.Route.Key.ProofThumbprint || input.Proof.KeyRef().Thumbprint == device.SigningKey.Thumbprint {
		return nil, session.ErrProofBinding
	}
	if len(input.RouteIssuerKID) == 0 || len(input.RouteIssuerKID) > 64 || input.RouteIssuerPublic == ([32]byte{}) {
		return nil, authority.ErrInvalidAuthority
	}
	// This lab assembly still uses the existing fixed-clock destination wire
	// adapters. A live production clock and durable state are later gates.
	now := input.Clock.NowUnix()
	if now == 0 {
		return nil, authority.ErrInvalidAuthority
	}
	client, err := NewAuthorityClientFromRuntime(ctx, input.Runtime, input.Freshness, input.Issuers, input.Checkpoints, input.Clock)
	if err != nil {
		return nil, err
	}
	return assembleStandalone(configuration, input.Route, service, readiness, input.Proof, client, append([]byte(nil), input.RouteIssuerKID...), input.RouteIssuerPublic, now, nil)
}

func assembleStandalone(configuration democonfig.Config, route authority.AcquireRequest, service democonfig.ServiceFixture, readiness wirepeer.Readiness, proof *TSProofOwner, authorityClient *AuthorityClient, routeIssuerKID []byte, routeIssuerPublic [32]byte, now uint64, dial transportSessionDialer) (*StandaloneAssembly, error) {
	fail := func(err error) (*StandaloneAssembly, error) { _ = authorityClient.Close(); return nil, err }
	proofKey := identity.TSProofKey{TSGeneration: uint64(route.Key.TSGeneration), Key: proof.KeyRef()}
	local := identity.LocalStateIntegrityKey{Key: identity.KeyRef{ID: sha256.Sum256([]byte("task4-local-state")), Purpose: identity.PurposeLocalStateIntegrity, Generation: 1, Thumbprint: sha256.Sum256([]byte("task4-local-thumbprint"))}}
	registry, err := identity.NewMemoryRegistry(route.Device, nil, []identity.TSProofKey{proofKey}, local)
	if err != nil {
		return fail(err)
	}
	connector := &wireConnector{proof: proof, readiness: readiness, now: now, dial: dial}
	channelOpener := &wireChannelOpener{proof: proof, issuerKID: routeIssuerKID, issuerPublicKey: routeIssuerPublic, now: now}
	sessions, err := session.NewManager(task4SessionLimits(), fixedClock{now}, authorityClient.Manager(), registry, connector, channelOpener)
	if err != nil {
		return fail(err)
	}
	spec := session.TransportSessionSpec{Generation: corestate.TSGeneration(route.Key.TSGeneration), ReuseKey: session.ReuseKey{SourceOperator: route.Key.SourceOperator, Gateway: "destination.edge", Profile: route.Key.Profile, Transport: "quic", DeviceID: route.Key.DeviceID, DeviceGeneration: route.Key.DeviceGeneration, PolicyDigest: route.Key.PolicyHash, PolicyGeneration: route.Key.PolicyGeneration}, Proof: proofKey}
	planner, err := NewSessionRoutePlanner(sessions, spec, proof)
	if err != nil {
		return fail(err)
	}
	opener, err := NewSecureRouteOpener(SecureRouteOpenerConfig{Authority: authorityClient, Sessions: sessions, Planner: planner, AcquireTemplate: route, ChannelID: corestate.ChannelID(sequence16(0x40))})
	if err != nil {
		return fail(err)
	}
	input := resolution.ResultInput{PresentationName: service.PresentationName, ServiceIdentity: service.ServiceIdentity, Intent: route.Intent, RecordExpiresAt: route.Intent.ExpiresAt}
	runtime, err := NewRuntime(RuntimeConfig{ListenAddress: configuration.Client.ProxyEndpoint, SharedSyntheticIP: netip.MustParseAddr(configuration.Client.SharedSyntheticIP), NowUnix: now, MaxConnections: configuration.Limits.MaxProxyConnections, MaxRequestBytes: configuration.Limits.MaxRequestBytes}, input, opener)
	if err != nil {
		_ = opener.Close()
		return fail(err)
	}
	return &StandaloneAssembly{Runtime: runtime, Opener: opener, Authority: authorityClient, Sessions: sessions}, nil
}

func (assembly *StandaloneAssembly) Close() error {
	if assembly == nil {
		return nil
	}
	var runtimeErr error
	if assembly.Runtime != nil {
		runtimeErr = assembly.Runtime.Close()
	}
	var openerErr error
	if assembly.Opener != nil {
		openerErr = assembly.Opener.Close()
	}
	var authorityErr error
	if assembly.Authority != nil {
		authorityErr = assembly.Authority.Close()
	}
	return errors.Join(runtimeErr, openerErr, authorityErr)
}

func task4SessionLimits() session.Limits {
	return session.Limits{MaxReuseKeys: 1, MaxSessions: 2, MaxChannels: 2, MaxPendingSessions: 1, MaxPendingChannels: 1, MaxWaitersPerChannel: 1, MaxStreams: 4, MaxPendingAdmissions: 2, MaxReuseKeyBytes: 512, MaxServiceIdentityBytes: 128, MaxStateBytes: 64 << 10, MaxRotationWaiters: 1, MaxRecoveryAttempts: 1, DrainTimeout: 5 * time.Second, RecoveryBackoff: time.Millisecond}
}
