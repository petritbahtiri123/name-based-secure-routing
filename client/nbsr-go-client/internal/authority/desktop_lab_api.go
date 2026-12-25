//go:build roadmap_fixture

package authority

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"net/http"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// DesktopLabOperator allows the existing Go demo to host the same loopback
// authority and local command dispatcher. It never grants a client an admin
// endpoint, and is intentionally excluded from default builds.
type DesktopLabOperator struct{ operator *desktopOperatorLab }

func NewDesktopLabOperator(route AcquireRequest, now func() uint64, enrollment InitialEnrollmentService, policy SourceOperatorAuthority) (*DesktopLabOperator, error) {
	operator, err := newDesktopOperatorLab(route, now, enrollment, policy)
	if err != nil {
		return nil, err
	}
	return &DesktopLabOperator{operator}, nil
}
func (o *DesktopLabOperator) NewRuntime(config SourceOperatorRuntimeConfig) (*SourceOperatorRuntime, error) {
	if o == nil || o.operator == nil || config.SourceOperator != o.operator.route.Key.SourceOperator || config.Profile != o.operator.route.Key.Profile {
		return nil, ErrBindingMismatch
	}
	o.operator.mu.Lock()
	defer o.operator.mu.Unlock()
	if o.operator.closed || o.operator.runtimeBound {
		return nil, ErrNotReady
	}
	config.Bootstrap, config.Enrollment, config.Authority = o.operator.gate, o.operator.gate, o.operator
	if o.operator.store != nil {
		config.RequestKeys = o.operator
	}
	config.NowUnix = o.operator.now
	runtime, err := NewSourceOperatorRuntime(config)
	if err == nil {
		o.operator.runtimeBound = true
	}
	return runtime, err
}
func (o *DesktopLabOperator) ClientCAPool() *x509.CertPool { return o.operator.gate.clientCAPool() }
func (o *DesktopLabOperator) Handler(runtime *SourceOperatorRuntime) http.Handler {
	return desktopLabPairingHandler(o.operator.gate, runtime)
}
func (o *DesktopLabOperator) DispatchAuthenticatedLocalCommand(words []string) (string, error) {
	// The caller must enforce OS peer authorization or an owned private
	// console before calling this method; it is not a network RPC.
	if o == nil || o.operator == nil {
		return "", ErrNotReady
	}
	if len(words) == 1 && words[0] == "help" {
		grant := "grant C " + o.operator.route.Intent.ServiceIdentity
		if o.operator.store != nil {
			grant += " [--ttl DURATION]"
		}
		return "pending | approve C CODE FINGERPRINT | " + grant + " | revoke C | status", nil
	}
	if len(words) == 2 && ((words[0] == "help" && words[1] == "grant") || (words[0] == "grant" && words[1] == "--help")) {
		help := "Usage: grant C " + o.operator.route.Intent.ServiceIdentity + "\nPurpose: Explicitly approve a single commissioned service after enrollment."
		if o.operator.store != nil {
			help += "\nOptional: --ttl DURATION (1s through 8h; administrative deadline only). Example: grant C " + o.operator.route.Intent.ServiceIdentity + " --ttl 8h"
		}
		return help, nil
	}
	return o.operator.dispatch(words)
}
func (o *DesktopLabOperator) EnrolledRoute() (AcquireRequest, error) {
	o.operator.mu.Lock()
	defer o.operator.mu.Unlock()
	if o.operator.checkStoredLocked(context.Background()) != nil || o.operator.state.Device == (identity.DeviceIdentity{}) {
		return AcquireRequest{}, ErrNotReady
	}
	return cloneACPServerAcquire(o.operator.route), nil
}
func (o *DesktopLabOperator) Close() {
	o.operator.mu.Lock()
	o.operator.closed = true
	o.operator.mu.Unlock()
	o.operator.gate.withdraw()
}

// DesktopLabController owns the pinned loopback HTTP2 exchange and enrollment
// controller. Its public output contains only the pairing receipt and the
// verified runtime/identity, not the ephemeral TLS private key.
type DesktopLabController struct {
	controller *desktopEnrollmentController
	exchange   *desktopLabHTTPExchange
}
type DesktopLabPending = desktopLabPending

func NewDesktopLabController(config HTTPRuntimeConfig, roots *x509.CertPool) (*DesktopLabController, error) {
	exchange, err := newDesktopLabHTTPExchange(config.Provider)
	if err != nil {
		return nil, err
	}
	controller, err := newDesktopEnrollmentController(config, roots, exchange)
	if err != nil {
		_ = exchange.Close()
		return nil, err
	}
	return &DesktopLabController{controller, exchange}, nil
}
func (c *DesktopLabController) RequestAccess(ctx context.Context) (DesktopLabPending, error) {
	return c.controller.RequestAccess(ctx)
}
func (c *DesktopLabController) CompleteEnrollment(ctx context.Context) (*ClientRuntime, identity.DeviceIdentity, error) {
	return c.controller.CompleteEnrollment(ctx)
}
func (c *DesktopLabController) Close() error { c.controller.Close(); return c.exchange.Close() }

// ConfigureDesktopLabTLS configures optional mTLS only for this lab HTTP2
// endpoint. The actual /acp/enroll handler still requires an approved cert.
func (o *DesktopLabOperator) ConfigureDesktopLabTLS(config *tls.Config) (*tls.Config, error) {
	if config == nil || len(config.Certificates) == 0 {
		return nil, ErrInvalidAuthority
	}
	result := config.Clone()
	result.ClientAuth = tls.VerifyClientCertIfGiven
	result.ClientCAs = o.ClientCAPool()
	return result, nil
}

// ProvisionDesktopLabPolicy creates a fresh, separately anchored lab policy.
// It never opens or repairs an existing installation.
func ProvisionDesktopLabPolicy(ctx context.Context, stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer, now func() uint64, enrollment InitialEnrollmentService, policy SourceOperatorAuthority) (*DesktopLabOperator, error) {
	store, state, err := provisionDesktopPolicyStore(ctx, stateDir, anchorDir, route, pin, signer)
	if err != nil {
		return nil, err
	}
	operator, err := newDurableDesktopOperatorLab(route, now, enrollment, policy, store, state)
	if err != nil {
		return nil, err
	}
	return &DesktopLabOperator{operator}, nil
}

// OpenDesktopLabPolicy verifies the commissioned scope and retained anchor;
// startup withdraws unconfirmed or issued access rather than reissuing it.
func OpenDesktopLabPolicy(ctx context.Context, stateDir, anchorDir string, route AcquireRequest, pin [32]byte, signer crypto.Signer, now func() uint64, enrollment InitialEnrollmentService, policy SourceOperatorAuthority) (*DesktopLabOperator, error) {
	store, state, err := openDesktopPolicyStore(ctx, stateDir, anchorDir, route, pin, signer)
	if err != nil {
		return nil, err
	}
	operator, err := newDurableDesktopOperatorLab(route, now, enrollment, policy, store, state)
	if err != nil {
		return nil, err
	}
	return &DesktopLabOperator{operator}, nil
}
