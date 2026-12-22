package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/session"
	"testing"

	"nbsr.local/client/nbsr-go-client/demo/internal/bootstrap"
	democonfig "nbsr.local/client/nbsr-go-client/demo/internal/config"
	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestStandaloneAssemblyUsesTheConcreteSecureRouteOpener(t *testing.T) {
	root := testfixture.TempDir(t)
	server, err := fixture.StartStandaloneAt(testfixture.TempDir(t), "127.0.0.1:0", root)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	state, err := bootstrap.Load(root)
	if err != nil {
		t.Fatal(err)
	}
	configuration := democonfig.Config{Client: democonfig.ClientConfig{ProxyEndpoint: "127.0.0.1:0", ACPEndpoint: state.Endpoint, SharedSyntheticIP: democonfig.SharedSyntheticIP}, Limits: democonfig.Limits{MaxProxyConnections: 2, MaxRequestBytes: 4096}}
	service := democonfig.ServiceFixture{Classification: democonfig.DemoFixtureClassification, PresentationName: "service-a.nbsr.test", ServiceIdentity: state.AcquireTemplate.Intent.ServiceIdentity, Transport: "tcp", Port: 8080}
	assembly, err := NewStandaloneAssembly(configuration, state, service, wirepeer.Readiness{ALPN: wirepeer.ALPN, QUICVersion: wirepeer.QUICVersion, TLSVersion: wirepeer.TLSVersion, Endpoint: "127.0.0.1:1", ServerName: "destination.edge"})
	if err != nil {
		t.Fatal(err)
	}
	defer assembly.Close()
	if assembly.Runtime == nil || assembly.Opener == nil || assembly.Runtime.ProxyAddress() == "" {
		t.Fatal("standalone assembly did not use shared secure runtime")
	}
}

func TestEnrolledAssemblySharesRuntimeAndLocalProof(t *testing.T) {
	defaults, err := fixture.Start(testfixture.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	route := defaults.AcquireRequest()
	defaults.Close()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := NewTSProofOwner(key, uint64(route.Key.TSGeneration))
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	route.Key.ProofThumbprint = authority.ProofKeyThumbprint(proof.KeyRef().Thumbprint)
	view := session.DestinationRouteView{ServiceIdentity: route.Intent.ServiceIdentity, ServiceDigest: corestate.ServiceDigest(route.Key.ServiceDigest), Intent: route.Intent, ProofThumbprint: proof.KeyRef().Thumbprint}
	copy(view.ProofPublicKey[:], proof.PublicKey())
	server, err := fixture.Start(testfixture.TempDir(t), fixture.WithRouteInputs(route, view))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	route = server.AcquireRequest()
	r, fresh, checkpoint, clock := runtimeFromFixtureIdentity(t, server)
	defer r.Close()
	if err = r.StartPersisted(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	kid, pub := server.RouteIssuerTrust()
	input := EnrolledAssemblyInput{Runtime: r, Freshness: fresh, Issuers: server.Issuers(), Checkpoints: checkpoint, Clock: clock, Route: route, Proof: proof, RouteIssuerKID: kid, RouteIssuerPublic: pub}
	configuration := democonfig.Config{Client: democonfig.ClientConfig{ProxyEndpoint: "127.0.0.1:0", SharedSyntheticIP: democonfig.SharedSyntheticIP}, Limits: democonfig.Limits{MaxProxyConnections: 2, MaxRequestBytes: 4096}}
	service := democonfig.ServiceFixture{Classification: democonfig.DemoFixtureClassification, PresentationName: "service-a.nbsr.test", ServiceIdentity: route.Intent.ServiceIdentity, Transport: route.Intent.Transport, Port: route.Intent.Port}
	readiness := wirepeer.Readiness{ALPN: wirepeer.ALPN, QUICVersion: wirepeer.QUICVersion, TLSVersion: wirepeer.TLSVersion, Endpoint: "127.0.0.1:1", ServerName: "destination.edge"}
	wrong := input
	wrong.Route.Device.ID[0] ^= 1
	if _, err = NewEnrolledAssembly(t.Context(), configuration, wrong, service, readiness); !errors.Is(err, authority.ErrBindingMismatch) {
		t.Fatal("foreign route identity accepted", err)
	}
	wrong = input
	wrong.Route.Key.ProofThumbprint[0] ^= 1
	if _, err = NewEnrolledAssembly(t.Context(), configuration, wrong, service, readiness); !errors.Is(err, session.ErrProofBinding) {
		t.Fatal("wrong proof accepted", err)
	}
	assembly, err := NewEnrolledAssembly(t.Context(), configuration, input, service, readiness)
	if err != nil {
		t.Fatal(err)
	}
	defer assembly.Close()
	if assembly.Runtime == nil || assembly.Opener == nil || assembly.Runtime.ProxyAddress() == "" {
		t.Fatal("shared proxy not constructed")
	}
	if _, err = assembly.Authority.AcquireRoute(t.Context(), route); err != nil {
		t.Fatal("route manager did not acquire exact signed grant", err)
	}
	bad := fresh
	bad.DeviceID[0] ^= 1
	if err = r.Refresh(t.Context(), bad); err == nil {
		t.Fatal("wrong refresh accepted")
	}
	if _, err = assembly.Authority.Manager().CaptureGeneration(); err == nil {
		t.Fatal("assembly retained stale grant readiness")
	}
}
