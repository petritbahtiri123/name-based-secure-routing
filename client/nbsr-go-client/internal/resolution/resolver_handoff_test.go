package resolution_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"nbsr.local/client/nbsr-go-client/internal/adapter/proxy"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
)

type resolverAcquireRecorder struct {
	recordedRoutes
	requests []authority.AcquireRequest
}

func (r *resolverAcquireRecorder) OpenVerifiedRoute(ctx context.Context, route *resolution.MappedRoute) (io.ReadWriteCloser, error) {
	request, err := route.BuildAcquireRequest(authority.AcquireRequest{
		Key: authority.AuthorityKey{IntentDigest: authority.RouteIntentDigest{0xff}, Port: 1},
	})
	if err != nil {
		return nil, err
	}
	r.requests = append(r.requests, request)
	return r.recordedRoutes.OpenVerifiedRoute(ctx, route)
}

// This worker consumes only the Python harness's synthetic test data.
// The recorder is an observer, not a transport or grant issuer.
func TestPythonResolverBindingReachesGoRouter(t *testing.T) {
	path := os.Getenv("NBSR_TEST_RESOLVER_BINDING")
	if path == "" {
		t.Skip("requires a binding from the UDP Name Node integration test")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var test struct {
		Name, Synthetic string
		Now, Expiry     uint64
		Intent          authority.RouteIntent
	}
	if err := json.Unmarshal(raw, &test); err != nil {
		t.Fatal(err)
	}
	input := resolution.ResultInput{
		PresentationName: test.Name, ServiceIdentity: test.Intent.ServiceIdentity,
		Intent: test.Intent, RecordExpiresAt: test.Expiry,
	}
	result, err := resolution.NewResult(input, test.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolution.NewResult(input, test.Expiry); err == nil {
		t.Fatal("expired resolver input accepted")
	}
	store, err := corestate.NewStore(corestate.Limits{
		MaxGenerations: 1, MaxMappings: 1, MaxServices: 1, MaxStreams: 1,
		MaxMappingBytes: 32768, MaxServiceBytes: 1, MaxStreamBytes: 1,
		MaxServiceIdentityBytes: 64, MaxPolicyContextBytes: 64, MaxCanonicalNameBytes: 253,
		MaxRouteIntentBytes: 4096, MaxTargetEdgeBytes: 1024,
	}, integrationClock(test.Now), nil)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := resolution.NewRegistry(store, 1)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := netip.ParseAddr(test.Synthetic)
	if err != nil {
		t.Fatal(err)
	}
	service, err := resolution.NewService(registry, ip)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := service.Publish(result, "resolver-handoff-test")
	if err != nil || answer.SyntheticIP != ip {
		t.Fatalf("publish resolver binding: %v", err)
	}
	flows, err := resolution.NewFlowStore(resolution.FlowLimits{MaxEntries: 1, MaxBytes: 32})
	if err != nil {
		t.Fatal(err)
	}
	correlator, err := proxy.NewCorrelator(registry, flows)
	if err != nil {
		t.Fatal(err)
	}
	target, err := proxy.ParseHTTPConnect(strings.NewReader("CONNECT "+net.JoinHostPort(test.Name, strconv.Itoa(int(test.Intent.Port)))+" HTTP/1.1\r\n\r\n"), 1024)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := correlator.Bind(target)
	if err != nil || flow.MappingID != answer.MappingID {
		t.Fatalf("correlate explicit flow: %v", err)
	}
	opener := &resolverAcquireRecorder{}
	router, err := resolution.NewRouter(store, flows, opener)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := router.OpenFlow(context.Background(), flow.LocalFlowID)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveMapping(answer.MappingID); err != nil {
		t.Fatal(err)
	}
	if len(opener.routes) != 1 || len(opener.requests) != 1 {
		t.Fatal("expected one recorded route")
	}
	got := opener.routes[0]
	if got.MappingID != answer.MappingID || got.CanonicalName != test.Name ||
		got.ServiceIdentity != test.Intent.ServiceIdentity ||
		got.ServiceDigest != corestate.ServiceDigest(sha256.Sum256([]byte(test.Name))) ||
		!bytes.Equal(got.Intent.Canonical, test.Intent.Canonical) || !reflect.DeepEqual(got.Intent, test.Intent) {
		t.Fatal("Go router did not preserve the exact resolver-originated intent")
	}
	request := opener.requests[0]
	intent := test.Intent
	key := request.Key
	if !reflect.DeepEqual(request.Intent, intent) ||
		key.IntentDigest != intent.Digest || key.ServiceDigest != authority.ServiceDigest(got.ServiceDigest) ||
		key.SourceOperator != intent.SourceOperator || key.SourceEdge != intent.SourceEdge ||
		key.TargetOperator != intent.TargetOperator || key.TargetEdgeSetDigest != authority.TargetEdgeSetDigest(intent.TargetEdges) ||
		key.Transport != intent.Transport || key.Port != intent.Port || key.PolicyHash != intent.PolicyHash {
		t.Fatal("authority request did not bind the exact resolver intent, scope and policy")
	}

	if _, err := correlator.Bind(target); err == nil || len(opener.requests) != 1 {
		t.Fatal("removed mapping was usable")
	}
	if path := os.Getenv("NBSR_TEST_RESOLVER_ACQUIRE"); path != "" {
		out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		writeErr := json.NewEncoder(out).Encode(request)
		closeErr := out.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("test authority handoff: %v / %v", writeErr, closeErr)
		}
	}
}
