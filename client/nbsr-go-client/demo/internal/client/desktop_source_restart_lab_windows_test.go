//go:build windows && roadmap_fixture

package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
)

func TestActualDesktopSourceReopensCommissionedPolicy(t *testing.T) {
	root := testfixture.TempDir(t)
	deviceRoot := filepath.Join(root, "device")
	server, err := fixture.StartDesktopLab(root, authority.ProofKeyThumbprint{1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	if server.Commissioning == nil {
		t.Fatal("missing commissioned source")
	}
	trusted := *server.Commissioning
	deviceProfile, err := authority.ProvisionDesktopLabSoftwareIdentity(t.Context(), deviceRoot, server.Route.Key.SourceOperator, server.Route.Key.Profile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := authority.HTTPRuntimeConfig{Provider: authority.HTTPProviderConfig{Endpoint: server.Endpoint, TLSConfig: server.TLS, SourceOperator: server.Route.Key.SourceOperator, Profile: server.Route.Key.Profile, Signer: deviceProfile.Signer, ResultIssuers: server.Issuers, RequestIDs: &requestIDs{}, Options: authority.HTTPProviderOptions{MaxAttempts: 1}, NowUnix: fixture.DesktopLabNow}, EnrollmentIssuers: server.Issuers, EnrollmentStore: deviceProfile.Store, Floors: authority.NewMemoryGenerationFloorStore(1024), Checkpoints: checkpointVerifier{claims: server.Checkpoint}, Observer: discardObserver{}}
	controller, err := authority.NewDesktopLabController(cfg, server.ClientRoots)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	pending, err := controller.RequestAccess(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = server.Operator.DispatchAuthenticatedLocalCommand([]string{"approve", "C", pending.Code, fmt.Sprintf("%x", pending.Fingerprint)}); err != nil {
		t.Fatal(err)
	}
	runtime, device, err := controller.CompleteEnrollment(t.Context())
	if err != nil || runtime.Ready() {
		t.Fatal("enrollment", err)
	}
	fresh := authority.FreshnessRequest{SourceOperator: device.SourceOperatorID, Profile: server.Route.Key.Profile, DeviceID: device.ID, DeviceGeneration: device.CredentialGeneration, DeadlineUnix: fixture.DesktopLabNow() + 30}
	if err = runtime.StartPersisted(t.Context(), fresh); err != nil {
		t.Fatal(err)
	}
	if _, err = server.Operator.DispatchAuthenticatedLocalCommand([]string{"grant", "C", server.Route.Intent.ServiceIdentity}); err != nil {
		t.Fatal(err)
	}
	route := server.Route
	route.Device = device
	route.Key.DeviceID = device.ID
	route.Key.DeviceGeneration = device.CredentialGeneration
	result, err := runtime.Acquire(t.Context(), route)
	if err != nil || sha256.Sum256(result.ExactRouteGrant) == ([32]byte{}) {
		t.Fatal("grant", err)
	}
	if err = runtime.Close(); err != nil {
		t.Fatal(err)
	}
	server.Close()
	restored, err := fixture.OpenDesktopLab(root, trusted)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restored.Close)
	if restored.Endpoint != server.Endpoint || restored.RouteIssuerPublic != server.RouteIssuerPublic || restored.Commissioning.Pins != trusted.Pins || !bytes.Equal(restored.Commissioning.Certificate, trusted.Certificate) {
		t.Fatal("commissioned authority changed")
	}
	reopened, err := authority.OpenDesktopLabSoftwareIdentity(t.Context(), deviceRoot, route.Key.SourceOperator, route.Key.Profile, fixture.DesktopLabNow())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Provider.Signer, cfg.EnrollmentStore = reopened.Signer, reopened.Store
	current, err := authority.NewHTTPClientRuntime(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	if err = current.StartPersisted(t.Context(), fresh); err != nil || !current.Ready() {
		t.Fatal("same device could not refresh", err)
	}
	route.RequestID[0] ^= 0x7f
	if _, err = current.Acquire(t.Context(), route); !errors.Is(err, authority.ErrPolicyDenied) {
		t.Fatal("new grant after actual source reopen", err)
	}
	status, err := restored.Operator.DispatchAuthenticatedLocalCommand([]string{"status"})
	if err != nil || status != "C gateway revocation pending; new grants denied." {
		t.Fatal("issued grant was not pending acknowledgement", status, err)
	}
	if err = current.Close(); err != nil {
		t.Fatal(err)
	}
	restored.Close()
	if err = os.Remove(filepath.Join(root, "desktop-source", "desktop-acp-idempotency.cbor")); err != nil {
		t.Fatal(err)
	}
	if again, err := fixture.OpenDesktopLab(root, trusted); err == nil {
		again.Close()
		t.Fatal("missing idempotency restored")
	}
}
