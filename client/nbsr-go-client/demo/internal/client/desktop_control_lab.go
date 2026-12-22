//go:build roadmap_fixture

package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// DesktopControlSession runs the actual opted-in lab controller and operator
// in a private process. It verifies control-plane admission, not application
// availability: no status here is an HTTP origin receipt.
type desktopControlIdentity struct {
	signer identity.Signer
	store  authority.EnrollmentStateStore
	reopen func(context.Context, uint64) (identity.Signer, authority.EnrollmentStateStore, error)
}

type DesktopControlSession struct {
	mu                      sync.Mutex
	server                  *fixture.DesktopLabServer
	controller              *authority.DesktopLabController
	runtime                 *authority.ClientRuntime
	reopenRuntime           func(context.Context) (*authority.ClientRuntime, error)
	client                  *AuthorityClient
	proof                   *TSProofOwner
	proofCheck              func() error
	proofInvalid            bool
	reservation             *authority.Reservation
	route                   authority.AcquireRequest
	paired, closed, revoked bool
	applicationAttempted    bool
	applicationClosed       bool
	applicationReceipt      *DesktopApplicationReceipt
}

type DesktopPairReceipt struct {
	Code        string `json:"code"`
	Fingerprint string `json:"fingerprint"`
	TTLSeconds  int    `json:"ttl_seconds"`
}

type desktopSessionClock struct{}

func (desktopSessionClock) NowUnix() uint64 { return fixture.DesktopLabNow() }

// DesktopControlProfile carries only public commissioning and enrolled identity.
// Its owner must retain it outside the restored profile; it is not self-trust.
type DesktopControlProfile struct {
	Source   fixture.DesktopLabCommissioning
	ProofPin [32]byte
	Device   identity.DeviceIdentity
}

func desktopRuntimeConfig(server *fixture.DesktopLabServer, signer identity.Signer, store authority.EnrollmentStateStore) authority.HTTPRuntimeConfig {
	return authority.HTTPRuntimeConfig{Provider: authority.HTTPProviderConfig{Endpoint: server.Endpoint, TLSConfig: server.TLS, SourceOperator: server.Route.Key.SourceOperator, Profile: server.Route.Key.Profile, Signer: signer, ResultIssuers: server.Issuers, RequestIDs: &requestIDs{}, Options: authority.HTTPProviderOptions{MaxAttempts: 1}, NowUnix: fixture.DesktopLabNow}, EnrollmentIssuers: server.Issuers, EnrollmentStore: store, Floors: authority.NewMemoryGenerationFloorStore(1024), Checkpoints: checkpointVerifier{claims: server.Checkpoint}, Observer: discardObserver{}}
}

func NewDesktopControlSession(dir string) (*DesktopControlSession, error) {
	return newDesktopControlSession(dir, false)
}
func NewProtectedDesktopControlSession(dir string) (*DesktopControlSession, error) {
	return newDesktopControlSession(dir, true)
}
func newDesktopControlSession(dir string, protected bool) (*DesktopControlSession, error) {
	proofProvider, identityProvider, sourceProvider := newDesktopControlProof, newDesktopControlIdentity, fixture.StartDesktopLab
	if protected {
		proofProvider, identityProvider, sourceProvider = newProtectedDesktopControlProof, newProtectedDesktopControlIdentity, fixture.StartProtectedDesktopLab
	}
	proof, proofCheck, err := proofProvider(dir)
	if err != nil {
		return nil, err
	}
	server, err := sourceProvider(dir, authority.ProofKeyThumbprint(proof.KeyRef().Thumbprint))
	if err != nil {
		clear(proof.private)
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			server.Close()
			clear(proof.private)
		}
	}()
	device, err := identityProvider(dir, server.Route.Key.SourceOperator, server.Route.Key.Profile)
	if err != nil {
		return nil, err
	}
	cfg := desktopRuntimeConfig(server, device.signer, device.store)
	var reopenRuntime func(context.Context) (*authority.ClientRuntime, error)
	if device.reopen != nil {
		reopenRuntime = func(ctx context.Context) (*authority.ClientRuntime, error) {
			signer, store, err := device.reopen(ctx, fixture.DesktopLabNow())
			if err != nil {
				return nil, err
			}
			reopened := cfg
			reopened.Provider.Signer, reopened.EnrollmentStore = signer, store
			return authority.NewHTTPClientRuntime(reopened)
		}
	}
	controller, err := authority.NewDesktopLabController(cfg, server.ClientRoots)
	if err != nil {
		return nil, err
	}
	ok = true
	return &DesktopControlSession{server: server, controller: controller, proof: proof, proofCheck: proofCheck, reopenRuntime: reopenRuntime}, nil
}
func (s *DesktopControlSession) Pair(ctx context.Context) (DesktopPairReceipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.paired {
		return DesktopPairReceipt{}, authority.ErrNotReady
	}
	if err := s.checkProofLocked(); err != nil {
		return DesktopPairReceipt{}, err
	}
	pending, err := s.controller.RequestAccess(ctx)
	if err != nil {
		return DesktopPairReceipt{}, err
	}
	s.paired = true
	now := fixture.DesktopLabNow()
	if pending.ExpiresUnix <= now {
		return DesktopPairReceipt{}, authority.ErrExpired
	}
	ttl := min(pending.ExpiresUnix-now, uint64(120))
	return DesktopPairReceipt{Code: pending.Code, Fingerprint: fmt.Sprintf("%x", pending.Fingerprint), TTLSeconds: int(ttl)}, nil
}

func (s *DesktopControlSession) Check(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "unverified", authority.ErrClosed
	}
	if s.revoked {
		return "revoked", nil
	}
	if s.applicationReceipt != nil {
		return "application_proved", nil
	}
	if s.applicationAttempted {
		return "application_unverified", nil
	}
	if s.client == nil {
		if err := s.checkProofLocked(); err != nil {
			return "unverified", err
		}
	}
	if !s.paired {
		return "not_enrolled", nil
	}
	if s.client == nil {
		r, device, err := s.controller.CompleteEnrollment(ctx)
		if errors.Is(err, authority.ErrBootstrapUnauthorized) {
			return "pending", nil
		}
		if err != nil {
			return "unverified", err
		}
		// The persisted Windows lab profile reopens the exact committed identity
		// before current authority freshness. The bootstrap runtime never grants.
		if s.reopenRuntime != nil {
			if err = r.Close(); err != nil {
				return "unverified", err
			}
			r, err = s.reopenRuntime(ctx)
			if err != nil {
				return "unverified", err
			}
		}
		s.runtime = r
		route := s.server.Route
		route.Device = device
		route.Key.DeviceID = device.ID
		route.Key.DeviceGeneration = device.CredentialGeneration
		fresh := authority.FreshnessRequest{SourceOperator: route.Key.SourceOperator, Profile: route.Key.Profile, DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration, DeadlineUnix: fixture.DesktopLabNow() + 30}
		if err = r.StartPersisted(ctx, fresh); err != nil {
			return "unverified", err
		}
		client, err := NewAuthorityClientFromRuntime(ctx, r, fresh, s.server.Issuers, checkpointVerifier{claims: s.server.Checkpoint}, desktopSessionClock{})
		if err != nil {
			return "unverified", err
		}
		s.client, s.route = client, route
	}
	// An explicit IT/client access check must verify current authority evidence.
	// This is not a change to the protocol's background grant/cache TTL.
	if err := s.refreshAuthority(ctx); err != nil {
		return "unverified", err
	}
	if s.reservation == nil {
		request := s.route
		request.DeadlineUnix = fixture.DesktopLabNow() + 30
		if _, err := rand.Read(request.RequestID[:]); err != nil {
			return "unverified", err
		}
		reservation, err := s.client.AcquireRoute(ctx, request)
		if errors.Is(err, authority.ErrPolicyDenied) {
			return "policy_denied", nil
		}
		if err != nil {
			return "unverified", err
		}
		s.reservation = &reservation
		s.route = request
	}
	snapshot, err := s.client.Manager().CaptureGeneration()
	if err != nil {
		return "unverified", err
	}
	if err = s.client.Manager().ValidateForNewWork(*s.reservation, snapshot, fixture.DesktopLabNow()); err != nil {
		return "unverified", err
	}
	// No destination listener or application receipt in this process mode.
	return "grant_verified", nil
}

func (s *DesktopControlSession) checkProofLocked() error {
	if s.proofInvalid || s.proof == nil {
		return authority.ErrNotReady
	}
	if s.proofCheck != nil {
		if err := s.proofCheck(); err != nil {
			s.proofInvalid = true
			clear(s.proof.private)
			if s.client != nil {
				_ = s.client.Close()
			} else if s.runtime != nil {
				_ = s.runtime.Close()
			}
			return err
		}
	}
	return nil
}

// Called with the session lock held. The same verification is required just
// before the one-shot signed gateway proof, not merely after a previous check.
func (s *DesktopControlSession) refreshAuthority(ctx context.Context) error {
	if err := s.checkProofLocked(); err != nil {
		return err
	}
	if s.runtime == nil || s.client == nil {
		return authority.ErrNotReady
	}
	fresh := authority.FreshnessRequest{SourceOperator: s.route.Key.SourceOperator, Profile: s.route.Key.Profile, DeviceID: s.route.Device.ID, DeviceGeneration: s.route.Device.CredentialGeneration, DeadlineUnix: fixture.DesktopLabNow() + 30}
	evidence, err := s.runtime.Freshness(ctx, fresh)
	if err != nil {
		return err
	}
	_, err = s.client.Manager().PublishFreshness(ctx, fresh, evidence)
	return err
}

// Operator must only be called after owner-console or OS peer authorization
// by the private parent. A client callback is never given this method.
func (s *DesktopControlSession) Operator(words []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return "", authority.ErrClosed
	}
	message, err := s.server.Operator.DispatchAuthenticatedLocalCommand(words)
	if err != nil {
		return "", err
	}
	if len(words) == 2 && words[0] == "revoke" && words[1] == "C" {
		s.revoked = true
		if s.client != nil && s.reservation != nil && !s.applicationClosed {
			if err = s.client.Manager().InvalidateGrant(s.reservation.RouteGrantDigest()); err != nil {
				return "", err
			}
		}
	}
	return message, nil
}
func (s *DesktopControlSession) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	if s.client != nil {
		_ = s.client.Close()
	} else if s.runtime != nil {
		_ = s.runtime.Close()
	}
	if s.controller != nil {
		_ = s.controller.Close()
	}
	s.server.Close()
	if s.proof != nil {
		clear(s.proof.private)
	}
}
