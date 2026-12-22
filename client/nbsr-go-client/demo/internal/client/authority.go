package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"time"

	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
)

type Option func(*options)
type options struct {
	tls         *tls.Config
	diagnostics chan<- authority.TransportDiagnostic
}

func WithTLSConfig(value *tls.Config) Option { return func(o *options) { o.tls = value } }

// WithTransportDiagnostics enables lossy error-class hints; delivery is nonblocking.
// Keep ch open until all requests finish. Concurrent close/send is unsupported.
func WithTransportDiagnostics(ch chan<- authority.TransportDiagnostic) Option {
	return func(o *options) { o.diagnostics = ch }
}

type AuthorityClient struct {
	manager  *authority.Manager
	provider authority.AuthorityProvider
	now      uint64
}

type AuthorityClientConfig struct {
	// Diagnostics must remain open until all requests finish; concurrent close/send
	// is unsupported. Hints are lossy and sanitized, never raw transport errors.
	Diagnostics             chan<- authority.TransportDiagnostic
	Endpoint                string
	TLSConfig               *tls.Config
	SourceOperator, Profile string
	DeviceID                [32]byte
	DeviceGeneration        uint64
	DeviceSigner            identity.Signer
	Issuers                 *authority.StaticIssuerResolver
	Checkpoint              authority.CheckpointClaims
	NowUnix                 uint64
}

func NewAuthorityClient(server *fixture.Server, opts ...Option) (*AuthorityClient, error) {
	var cfg options
	for _, apply := range opts {
		apply(&cfg)
	}
	tlsConfig := server.ClientTLSConfig()
	if cfg.tls != nil {
		tlsConfig = cfg.tls.Clone()
	}
	request := server.AcquireRequest()
	return NewAuthorityClientFromConfig(AuthorityClientConfig{Diagnostics: cfg.diagnostics, Endpoint: server.Endpoint(), TLSConfig: tlsConfig, SourceOperator: request.Key.SourceOperator, Profile: request.Key.Profile, DeviceID: request.Key.DeviceID, DeviceGeneration: request.Key.DeviceGeneration, DeviceSigner: server.DeviceSigner(), Issuers: server.Issuers(), Checkpoint: server.CheckpointClaims(), NowUnix: server.NowUnix()})
}

func NewAuthorityClientFromConfig(config AuthorityClientConfig) (*AuthorityClient, error) {
	if config.Endpoint == "" || config.TLSConfig == nil || config.DeviceSigner == nil || config.Issuers == nil || config.NowUnix == 0 {
		return nil, authority.ErrInvalidAuthority
	}
	requestIDs := &requestIDs{}
	provider, err := authority.NewHTTPProvider(authority.HTTPProviderConfig{Diagnostics: config.Diagnostics, Endpoint: config.Endpoint, TLSConfig: config.TLSConfig.Clone(), SourceOperator: config.SourceOperator, Profile: config.Profile, Signer: config.DeviceSigner, ResultIssuers: config.Issuers, RequestIDs: requestIDs, Options: authority.HTTPProviderOptions{MaxAttempts: 1, MaxConcurrent: 4, AttemptTimeout: 2 * time.Second}, NowUnix: func() uint64 { return config.NowUnix }})
	if err != nil {
		return nil, err
	}
	freshness := authority.FreshnessRequest{SourceOperator: config.SourceOperator, Profile: config.Profile, DeviceID: config.DeviceID, DeviceGeneration: config.DeviceGeneration, DeadlineUnix: config.NowUnix + 30}
	return newAuthorityClient(context.Background(), provider, freshness, config.Issuers, checkpointVerifier{claims: config.Checkpoint}, fixedClock{config.NowUnix})
}

// NewAuthorityClientFromRuntime uses the actual enrolled and activated runtime
// as the sole authority provider. The route client cannot accept a raw private
// key or construct an independent HTTP provider on this path. A successful
// constructor transfers lifecycle ownership to AuthorityClient.Close.
func NewAuthorityClientFromRuntime(ctx context.Context, runtime *authority.ClientRuntime, freshness authority.FreshnessRequest, issuers authority.IssuerResolver, checkpoints authority.CheckpointEvidenceVerifier, clock authority.Clock) (*AuthorityClient, error) {
	if ctx == nil || runtime == nil || !runtime.Ready() {
		return nil, authority.ErrNotReady
	}
	device, err := runtime.Identity()
	if err != nil {
		return nil, err
	}
	if device.ID != freshness.DeviceID || device.CredentialGeneration != freshness.DeviceGeneration || device.SourceOperatorID != freshness.SourceOperator {
		return nil, authority.ErrBindingMismatch
	}
	return newAuthorityClient(ctx, runtime, freshness, issuers, checkpoints, clock)
}

func newAuthorityClient(ctx context.Context, provider authority.AuthorityProvider, freshness authority.FreshnessRequest, issuers authority.IssuerResolver, checkpoints authority.CheckpointEvidenceVerifier, clock authority.Clock) (*AuthorityClient, error) {
	verifier, err := authority.NewVerifier(issuers)
	if err != nil {
		_ = provider.Close()
		return nil, err
	}
	manager, err := authority.NewManager(authority.Limits{MaxCacheEntries: 8, MaxPending: 4, MaxWaitersPerPending: 4, MaxRequestRecords: 64, MaxCacheBytes: 1 << 20, MaxPendingBytes: 1 << 20, MaxRequestBytes: 1 << 20, MaxGrantBytes: 128 << 10, MaxCheckpointEvidenceBytes: 1024, MaxServiceIdentityBytes: 128}, clock, provider, verifier, checkpoints, authority.NewMemoryGenerationFloorStore(1024), discardObserver{})
	if err != nil {
		_ = provider.Close()
		return nil, err
	}
	supplied, err := provider.Freshness(ctx, freshness)
	if err != nil {
		_ = manager.Close()
		return nil, err
	}
	if _, err = manager.PublishFreshness(ctx, freshness, supplied); err != nil {
		_ = manager.Close()
		return nil, err
	}
	return &AuthorityClient{manager: manager, provider: provider, now: clock.NowUnix()}, nil
}

func (c *AuthorityClient) AcquireRoute(ctx context.Context, request authority.AcquireRequest) (authority.Reservation, error) {
	return c.manager.Acquire(ctx, request)
}
func (c *AuthorityClient) Manager() *authority.Manager { return c.manager }
func (c *AuthorityClient) Close() error {
	if c == nil || c.manager == nil {
		return authority.ErrInvalidAuthority
	}
	return c.manager.Close()
}

type fixedClock struct{ now uint64 }

func (c fixedClock) NowUnix() uint64 { return c.now }

// Request IDs must not repeat after process restart or a byte-counter wrap.
type requestIDs struct{}

func (*requestIDs) NewRequestID() (authority.RequestID, error) {
	var id authority.RequestID
	if _, err := rand.Read(id[:]); err != nil {
		return authority.RequestID{}, err
	}
	if id == (authority.RequestID{}) {
		return authority.RequestID{}, authority.ErrInvalidAuthority
	}
	return id, nil
}

type checkpointVerifier struct{ claims authority.CheckpointClaims }

func (v checkpointVerifier) VerifyFreshnessEvidence(ctx context.Context, f authority.ProviderFreshness, r authority.FreshnessRequest, now uint64) (authority.CheckpointClaims, error) {
	if err := ctx.Err(); err != nil {
		return authority.CheckpointClaims{}, err
	}
	if f.SourceOperator != r.SourceOperator || f.Profile != r.Profile || string(f.Evidence) != "demo-freshness-v1" || now >= v.claims.FreshUntil {
		return authority.CheckpointClaims{}, authority.ErrStaleFreshness
	}
	return v.claims, nil
}

type discardObserver struct{}

func (discardObserver) Observe(authority.Event) {}
