//go:build nbsr_local_runtime && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// Run a real loopback Name Node before provisioning the installed test runtime.
// The response carries internal lab context on an owned process pipe, not DNS.
func newResolverBoundRuntimeClient(t *testing.T, dir, gateway string, _ uint64) *wirepeer.RoadmapRuntimeClient {
	t.Helper()
	py := os.Getenv("NBSR_RUNTIME_TEST_PYTHON")
	if py == "" {
		t.Fatal("the installed start proof requires the Python entry point")
	}
	now := uint64(time.Now().Unix())
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-B", "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider",
		"tests/test_name_node.py::test_signed_name_over_udp_hands_off_live_resolution_context")
	cmd.Dir = os.Getenv("NBSR_RUNTIME_TEST_CLI_ROOT")
	if cmd.Dir == "" {
		cmd.Dir = filepath.Join("..", "..", "..", "..")
	}
	chosen := os.Getenv("NBSR_RUNTIME_TEST_RESOLVER_SERVICE")
	expected := "service-a.nbsr.test"
	if chosen != "" {
		name, e := resolution.CanonicalizePresentationName(chosen)
		if e != nil || name.String() != chosen || !strings.HasSuffix(chosen, ".test") {
			t.Fatal("expected a single local .test service name")
		}
		expected = chosen
	}
	cmd.Env = append(cmd.Environ(), "NBSR_TEST_PROVISION_RESOLVER_AT="+strconv.FormatUint(now, 10),
		"NBSR_TEST_PROVISION_RESOLVER_SERVICE="+chosen)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("local Name Node did not produce a verified test binding: %v; %s", err, out)
	}
	var reply struct {
		Name, Synthetic string
		Now, Expiry     uint64
		Intent          authority.RouteIntent
	}
	var count int
	for _, line := range bytes.Split(out, []byte("\n")) {
		if data, ok := bytes.CutPrefix(line, []byte("NBSR_PROVISIONING_BINDING ")); ok {
			count++
			if len(data) > 16384 || json.Unmarshal(data, &reply) != nil {
				t.Fatal("invalid local provisioning reply")
			}
		}
	}
	if count != 1 || reply.Now != now || reply.Name != expected ||
		reply.Intent.Transport != "tcp" || reply.Intent.Port != 8080 || len(reply.Intent.TargetEdges) != 1 {
		t.Fatal("local Name Node did not resolve the configured test service")
	}
	result, err := resolution.NewResult(resolution.ResultInput{PresentationName: reply.Name,
		ServiceIdentity: reply.Intent.ServiceIdentity, Intent: reply.Intent, RecordExpiresAt: reply.Expiry}, now)
	if err != nil {
		t.Fatal(err)
	}
	intent := result.Intent
	issuer, issuerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, proof, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	const kid = "local-resolver-rehearsal"
	key := authority.AuthorityKey{IntentDigest: intent.Digest,
		ServiceDigest: authority.ServiceDigest(result.ServiceDigest), SourceOperator: intent.SourceOperator,
		SourceEdge: intent.SourceEdge, TargetOperator: intent.TargetOperator,
		TargetEdgeSetDigest: authority.TargetEdgeSetDigest(intent.TargetEdges), Transport: intent.Transport,
		Port: intent.Port, ProofThumbprint: sha256.Sum256(public), PolicyHash: intent.PolicyHash}
	exactGrant, err := authority.SignDemoRouteGrant(ctx, authority.DemoRouteGrantInput{Key: key, Intent: intent,
		NotBefore: now, Nonce: nonce, KID: []byte(kid)}, issuerKey)
	clear(issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	route := wirepeer.LocalHTTPRoute{Service: result.ServiceIdentity, SourceOperator: intent.SourceOperator,
		SourceEdge: intent.SourceEdge, DestinationOperator: intent.TargetOperator, DestinationEdge: intent.TargetEdges[0],
		Port: intent.Port, IssuerKID: kid, Issuer: [32]byte(issuer), ClientProof: [32]byte(public), GrantDigest: sha256.Sum256(exactGrant)}
	t.Log("signed Name Node intent provisioned with the exact test grant before installed start")
	return wirepeer.NewRoadmapRuntimeClientForProvisionedGrant(t, dir, gateway, route, proof, exactGrant)
}
