//go:build windows && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package authority

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestRoadmapPersistedDeviceAcrossInvocations(t *testing.T) {
	root := trustedEnrollmentTestRoot(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(action string) string {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestRoadmapPersistedDeviceWorker$", "-test.v")
		cmd.Env = append(os.Environ(), "NBSR_PERSISTED_DEVICE_TEST_ACTION="+action, "NBSR_PERSISTED_DEVICE_TEST_ROOT="+root)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s subprocess: %v\n%s", action, err, out)
		}
		for _, line := range strings.Split(string(out), "\n") {
			if _, value, ok := strings.Cut(line, "NBSR_PERSISTED "+action+" "); ok {
				return strings.TrimSpace(value)
			}
		}
		t.Fatalf("no %s receipt: %s", action, out)
		return ""
	}
	if got := run("missing"); got != "denied app=0" {
		t.Fatalf("missing identity result: %s", got)
	}
	enrolled := strings.TrimSuffix(run("enroll"), " app=0")
	granted := strings.TrimSuffix(run("grant"), " app=1")
	if !strings.HasPrefix(enrolled, "device=") || len(enrolled) != len("device=")+64 || granted != enrolled {
		t.Fatalf("persisted device did not match across processes: %s vs %s", enrolled, granted)
	}
	t.Log("fresh processes: missing identity denied (0 origin receipts); enrollment (0); persisted identity + separate grant (1)")
}

func TestRoadmapPersistedDeviceWorker(t *testing.T) {
	action := os.Getenv("NBSR_PERSISTED_DEVICE_TEST_ACTION")
	if action == "" {
		t.Skip("only in a dedicated rehearsal subprocess")
	}
	root := os.Getenv("NBSR_PERSISTED_DEVICE_TEST_ROOT")
	if !filepath.IsAbs(root) || !strings.HasSuffix(filepath.Clean(root), string(filepath.Separator)+enrollmentStateDirectorySuffix) {
		t.Fatal("invalid rehearsal state root")
	}
	port := os.Getenv("NBSR_PERSISTED_DEVICE_TEST_APP_PORT")
	if port != "" && port != "18761" && port != "18762" {
		t.Fatal("invalid lab app port")
	}
	if action == "enroll" && port != "" {
		if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(root, 0o700); err != nil {
			t.Fatal(err)
		}
		provisionTrustedEnrollmentTestACL(t, root)
	}
	store, err := newFileEnrollmentStateStoreForTest(root)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "GET" || req.URL.RequestURI() != "/" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits.Add(1)
		_, _ = fmt.Fprint(w, "operator-private-app")
	})
	var app *httptest.Server
	if port == "" || action == "rehearse-revoke" {
		app = httptest.NewServer(handler)
	} else {
		listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
		if err != nil {
			t.Fatal("test origin cannot listen on the configured loopback port")
		}
		app = &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}}
		app.Start()
	}
	defer app.Close()
	ctx := t.Context()
	issuer, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofPublic, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var issued [32]byte
	fixture := newSourceOperatorRuntimeFixture(t, filepath.Join(idempotencyTestRoot(t), "idempotency.cbor"),
		func(ctx context.Context, req VerifiedACPRequest) (ACPDecision, error) {
			decision := testSuccessACPDecision(req)
			if input, ok := req.Acquire(); ok {
				var nonce [16]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					return ACPDecision{}, err
				}
				wire, err := SignDemoRouteGrant(ctx, DemoRouteGrantInput{
					Key: input.Key, Intent: input.Intent, NotBefore: acpTestNow, Nonce: nonce,
					KID: []byte("nbsr-roadmap-test-route"),
				}, signer)
				if err != nil {
					return ACPDecision{}, err
				}
				decision.Artifact = wire
				issued = sha256.Sum256(wire)
			}
			return decision, nil
		})
	switch action {
	case "enroll":
		if _, err = rand.Read(fixture.request.Device.ID[:]); err != nil {
			t.Fatal(err)
		}
	case "grant", "rehearse-revoke":
		loaded, err := LoadEnrollmentState(ctx, store, fixture.now.Load())
		if err != nil || loaded.Ready {
			t.Fatalf("checkpoint must load without conferring readiness: %v", err)
		}
		if expected := os.Getenv("NBSR_PERSISTED_DEVICE_TEST_EXPECTED"); port != "" && expected != fmt.Sprintf("%x", sha256.Sum256(loaded.Identity.ID[:])) {
			t.Fatal("persisted device differs from the enrollment receipt")
		}
		fixture.request.Device = loaded.Identity
	case "missing":
	default:
		t.Fatal("invalid rehearsal action")
	}
	fixture.request.Key.DeviceID = fixture.request.Device.ID
	fixture.requestKey.DeviceID = fixture.request.Device.ID
	fixture.request.Key.ProofThumbprint = sha256.Sum256(proofPublic)
	fixture.request.Intent.TargetEdges = []string{"edge-b"}
	fixture.request.Key.TargetEdgeSetDigest = targetEdgeSetDigest(fixture.request.Intent.TargetEdges)
	fixture.request.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
	fixture, _, config, freshness := httpRestartWithStore(t, fixture, store)
	client, err := NewHTTPClientRuntime(config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = client.Acquire(ctx, fixture.request); !errors.Is(err, ErrNotReady) {
		t.Fatalf("grant without fresh startup: %v", err)
	}
	switch action {
	case "missing":
		if err = client.StartPersisted(ctx, freshness); err == nil || len(fixture.authority.operations()) != 0 || hits.Load() != 0 {
			t.Fatal("missing state authorized work")
		}
		t.Log("NBSR_PERSISTED missing denied app=0")
	case "enroll":
		if err = client.StartInitial(ctx, fixture.enrollmentRequest(), freshness); err != nil {
			t.Fatalf("enroll: %v", err)
		}
		ops := fixture.authority.operations()
		if len(ops) != 1 || ops[0] != ACPOperationFreshness || hits.Load() != 0 || issued != [32]byte{} {
			t.Fatal("enrollment granted access")
		}
		t.Logf("NBSR_PERSISTED enroll device=%x app=0", sha256.Sum256(fixture.request.Device.ID[:]))
	case "grant", "rehearse-revoke":
		if err = client.StartPersisted(ctx, freshness); err != nil {
			t.Fatalf("restore and check freshness: %v", err)
		}
		grant, err := client.Acquire(ctx, fixture.request)
		if err != nil || issued == [32]byte{} || sha256.Sum256(grant.ExactRouteGrant) != issued {
			t.Fatalf("explicit grant mismatch: %v", err)
		}
		if action == "rehearse-revoke" {
			controlPublic, controlProof, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			controlKey := fixture.request.Key
			controlKey.ProofThumbprint = sha256.Sum256(controlPublic)
			if _, err = rand.Read(controlKey.DeviceID[:]); err != nil {
				t.Fatal(err)
			}
			var nonce [16]byte
			if _, err = rand.Read(nonce[:]); err != nil {
				t.Fatal(err)
			}
			controlGrant, err := SignDemoRouteGrant(ctx, DemoRouteGrantInput{
				Key: controlKey, Intent: fixture.request.Intent, NotBefore: fixture.now.Load(), Nonce: nonce,
				KID: []byte("nbsr-roadmap-test-route"),
			}, signer)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			got, err := wirepeer.RoadmapFixtureSelectiveOnLoopback(ctx, t.TempDir(), fixture.now.Load(), grant.ExactRouteGrant, controlGrant, issued, issuer, proof, controlProof, port)
			if err != nil || got.Target != issued || got.ARequests != 1 || got.BRequests != 2 || hits.Load() != 0 {
				t.Fatalf("selective revocation receipts mismatch: %v", err)
			}
			t.Logf("NBSR_PERSISTED rehearse-revoke device=%x target_before=1 target_after=0 control_before=1 control_after=1 reset=true fresh_denied=true", sha256.Sum256(fixture.request.Device.ID[:]))
			return
		}
		target := netip.MustParseAddrPort(app.Listener.Addr().String())
		raw := []byte(fmt.Sprintf("{\"host\":\"127.0.0.1\",\"port\":%d}", target.Port()))
		ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		digest, body, err := wirepeer.RoadmapFixtureConfiguredApplication(ctx, t.TempDir(), fixture.now.Load(), grant.ExactRouteGrant, issued, issuer, proof, raw, []netip.AddrPort{target})
		if err != nil || digest != issued || string(body) != "operator-private-app" || hits.Load() != 1 {
			t.Fatalf("authorized app receipt mismatch: %v", err)
		}
		t.Logf("NBSR_PERSISTED grant device=%x app=1", sha256.Sum256(fixture.request.Device.ID[:]))
	}
}
