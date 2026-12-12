package authority

import (
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// HTTPRuntimeConfig binds enrollment and ACP to one operator and one clock.
// The caller supplies independently scoped verification and storage providers.
type HTTPRuntimeConfig struct {
	Provider          HTTPProviderConfig
	EnrollmentIssuers EnrollmentResultIssuerResolver
	EnrollmentStore   EnrollmentStateStore
	Floors            GenerationFloorStore
	Checkpoints       CheckpointEvidenceVerifier
	Observer          Observer
}

type runtimeClock func() uint64

func (c runtimeClock) NowUnix() uint64 { return c() }

// NewHTTPClientRuntime constructs the control plane without enrollment or dialing.
// Call StartInitial explicitly, or StartPersisted to require an existing identity.
func NewHTTPClientRuntime(config HTTPRuntimeConfig) (*ClientRuntime, error) {
	p := config.Provider
	if p.TLSConfig == nil || p.TLSConfig.RootCAs == nil || p.TLSConfig.ServerName == "" ||
		isNilDependency(p.RequestIDs) || isNilDependency(p.ResultIssuers) || isNilDependency(config.EnrollmentStore) {
		return nil, ErrInvalidAuthority
	}
	p.TLSConfig = p.TLSConfig.Clone()
	p.TLSConfig.RootCAs = p.TLSConfig.RootCAs.Clone()
	if p.NowUnix == nil {
		p.NowUnix = func() uint64 { return uint64(time.Now().Unix()) }
	}
	gate, err := NewRestartGate(config.Floors, config.Checkpoints, runtimeClock(p.NowUnix), config.Observer)
	if err != nil {
		return nil, err
	}
	enrollment, err := NewEnrollmentHTTPClient(EnrollmentHTTPClientConfig{
		Endpoint: p.Endpoint, TLSConfig: p.TLSConfig, SourceOperator: p.SourceOperator, Profile: p.Profile,
		Signer: p.Signer, ResultIssuers: config.EnrollmentIssuers, Options: p.Options, NowUnix: p.NowUnix,
	})
	if err != nil {
		return nil, err
	}
	client, err := NewClientRuntime(ClientRuntimeConfig{
		SourceOperator: p.SourceOperator, Profile: p.Profile, EnrollmentStore: config.EnrollmentStore,
		Enrollment: enrollment, RestartGate: gate, NowUnix: p.NowUnix,
		ProviderFactory: func(device identity.DeviceIdentity) (AuthorityProvider, error) {
			if device.SigningKey != p.Signer.KeyRef() {
				return nil, ErrBindingMismatch
			}
			return NewHTTPProvider(p)
		},
	})
	if err != nil {
		_ = enrollment.Close()
		return nil, err
	}
	return client, nil
}
