//go:build roadmap_fixture

package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	democonfig "nbsr.local/client/nbsr-go-client/demo/internal/config"
	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type desktopClock struct{}

func (desktopClock) NowUnix() uint64 { return fixture.DesktopLabNow() }

func TestDesktopLabActualEnrollmentAndSharedProxy(t *testing.T) {
	_, proofPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := NewTSProofOwner(proofPrivate, 2)
	clear(proofPrivate)
	if err != nil {
		t.Fatal(err)
	}
	server, err := fixture.StartDesktopLab(testfixture.TempDir(t), authority.ProofKeyThumbprint(proof.KeyRef().Thumbprint))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ref := identity.KeyRef{ID: sha256.Sum256(pub), Thumbprint: sha256.Sum256(pub), Purpose: identity.PurposeDeviceACPRequest, Generation: 1}
	signer, err := identity.NewMemorySigner(ref, private)
	clear(private)
	if err != nil {
		t.Fatal(err)
	}
	clock := desktopClock{}
	checkpoint := checkpointVerifier{claims: server.Checkpoint}
	store := authority.NewMemoryEnrollmentStateStore()
	cfg := authority.HTTPRuntimeConfig{Provider: authority.HTTPProviderConfig{Endpoint: server.Endpoint, TLSConfig: server.TLS, SourceOperator: server.Route.Key.SourceOperator, Profile: server.Route.Key.Profile, Signer: signer, ResultIssuers: server.Issuers, RequestIDs: &requestIDs{}, Options: authority.HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock.NowUnix}, EnrollmentIssuers: server.Issuers, EnrollmentStore: store, Floors: authority.NewMemoryGenerationFloorStore(1024), Checkpoints: checkpoint, Observer: discardObserver{}}
	controller, err := authority.NewDesktopLabController(cfg, server.ClientRoots)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = controller.CompleteEnrollment(t.Context()); !errors.Is(err, authority.ErrBootstrapUnauthorized) {
		t.Fatal("unapproved enrolled", err)
	}
	if _, err = server.Operator.DispatchAuthenticatedLocalCommand([]string{"grant", "C", server.Route.Intent.ServiceIdentity}); err == nil {
		t.Fatal("grant before enrollment")
	}
	if _, err = server.Operator.DispatchAuthenticatedLocalCommand([]string{"approve", "C", pending.Code, fmt.Sprintf("%x", pending.Fingerprint)}); err != nil {
		t.Fatal(err)
	}
	runtime, device, err := controller.CompleteEnrollment(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	if device.SigningKey != ref || device.ID == ([32]byte{}) || runtime.Ready() {
		t.Fatal("invalid assigned identity")
	}
	fresh := authority.FreshnessRequest{SourceOperator: server.Route.Key.SourceOperator, Profile: server.Route.Key.Profile, DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration, DeadlineUnix: clock.NowUnix() + 30}
	if err = runtime.StartPersisted(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	route := server.Route
	route.Device = device
	route.Key.DeviceID = device.ID
	route.Key.DeviceGeneration = device.CredentialGeneration
	route.DeadlineUnix = clock.NowUnix() + 30
	denied := route
	denied.RequestID = authority.RequestID{7}
	if _, err = runtime.Acquire(t.Context(), denied); !errors.Is(err, authority.ErrPolicyDenied) {
		t.Fatal("enrollment conflated with grant", err)
	}
	if _, err = server.Operator.DispatchAuthenticatedLocalCommand([]string{"grant", "C", route.Intent.ServiceIdentity}); err != nil {
		t.Fatal(err)
	}
	cfgDemo := democonfig.Config{Client: democonfig.ClientConfig{ProxyEndpoint: "127.0.0.1:0", SharedSyntheticIP: democonfig.SharedSyntheticIP}, Limits: democonfig.Limits{MaxProxyConnections: 2, MaxRequestBytes: 4096}}
	service := democonfig.ServiceFixture{Classification: democonfig.DemoFixtureClassification, PresentationName: "service-a.nbsr.test", ServiceIdentity: route.Intent.ServiceIdentity, Transport: route.Intent.Transport, Port: route.Intent.Port}
	// This test proves installed proxy assembly and real admission only. It
	// deliberately does not claim an application receipt with no gateway.
	readiness := wirepeer.Readiness{ALPN: wirepeer.ALPN, QUICVersion: wirepeer.QUICVersion, TLSVersion: wirepeer.TLSVersion, Endpoint: "127.0.0.1:1", ServerName: "destination.edge"}
	assembly, err := NewEnrolledAssembly(t.Context(), cfgDemo, EnrolledAssemblyInput{Runtime: runtime, Freshness: fresh, Issuers: server.Issuers, Checkpoints: checkpoint, Clock: clock, Route: route, Proof: proof, RouteIssuerKID: server.RouteIssuerKID, RouteIssuerPublic: server.RouteIssuerPublic}, service, readiness)
	if err != nil {
		t.Fatal(err)
	}
	defer assembly.Close()
	if assembly.Runtime.ProxyAddress() == "" {
		t.Fatal("proxy not constructed")
	}
	reservation, err := assembly.Authority.AcquireRoute(t.Context(), route)
	if err != nil {
		t.Fatal(err)
	}
	if reservation.RouteGrantDigest() == (authority.RouteGrantDigest{}) {
		t.Fatal("no signed grant")
	}
	if _, err = server.Operator.DispatchAuthenticatedLocalCommand([]string{"revoke", "C"}); err != nil {
		t.Fatal(err)
	}
	after := route
	after.RequestID = authority.RequestID{8}
	if _, err = runtime.Acquire(t.Context(), after); !errors.Is(err, authority.ErrPolicyDenied) {
		t.Fatal("revoked authority issued new grant", err)
	}
	if status, _ := server.Operator.DispatchAuthenticatedLocalCommand([]string{"status"}); status != "C gateway revocation pending; new grants denied." {
		t.Fatal("unverified gateway termination claimed", status)
	}
}
