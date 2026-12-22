package authority

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

// Fresh processes use the same HTTP/2 operator. Storage is supplied by each test.
// A parent retains the fixture floor and operates the same HTTP/2 server.

type deviceRestartFixture struct {
	Root, Endpoint string
	Input          []byte
	Certificate    []byte
	Issuers        []IssuerRecord
	Device         identity.DeviceIdentity
	Fresh          FreshnessRequest
	Floor          SignedGenerationFloor
	Sequence       uint32
	RejectStartup  bool
}

func exerciseDeviceRestarts(t *testing.T, fixture *sourceOperatorRuntimeFixture, server *httptest.Server, cfg HTTPRuntimeConfig, fresh FreshnessRequest, root string, privateInput []byte) {
	t.Helper()
	ctx := context.Background()
	var err error
	input := makeDeviceRestartFixture(t, fixture, server, fresh, root, privateInput)
	for i := 1; i <= 2; i++ {
		input.Sequence = uint32(i)
		input.Floor, err = cfg.Floors.Load(ctx, fresh.SourceOperator, fresh.Profile)
		if err != nil {
			t.Fatal(err)
		}
		before := len(fixture.authority.operations())
		output := runDeviceRestartWorker(t, input)
		var next SignedGenerationFloor
		if json.NewDecoder(bytes.NewReader(output)).Decode(&next) != nil || next.SourceOperator != fresh.SourceOperator || next.Profile != fresh.Profile || next.Generation <= input.Floor.Generation {
			t.Fatal("floor failed to advance")
		}
		if err := cfg.Floors.StoreHigher(ctx, next); err != nil {
			t.Fatal(err)
		}
		ops := fixture.authority.operations()
		if len(ops) != before+1 || ops[before] != ACPOperationFreshness {
			t.Fatal("restart did not require exactly one fresh ACP exchange")
		}
	}
}

func makeDeviceRestartFixture(t *testing.T, fixture *sourceOperatorRuntimeFixture, server *httptest.Server, fresh FreshnessRequest, root string, privateInput []byte) deviceRestartFixture {
	t.Helper()
	issuer := func(kid []byte, pub [32]byte, purpose uint16) IssuerRecord {
		return IssuerRecord{KID: kid, PublicKey: pub, Purpose: purpose, SourceOperator: fresh.SourceOperator, Profile: fresh.Profile, Generation: 1, NotBefore: acpTestNow - 1, ExpiresAt: acpTestNow + 10}
	}
	acp, _ := ACPResultSigningPurpose()
	enrollment, _ := EnrollmentResultSigningPurpose()
	return deviceRestartFixture{Root: root, Input: privateInput, Endpoint: server.URL, Certificate: server.Certificate().Raw, Device: fixture.request.Device, Fresh: fresh,
		Issuers: []IssuerRecord{issuer(fixture.acpSigner.kid, fixture.acpSigner.public, acp), issuer(fixture.enrollmentSigner.kid, fixture.enrollmentSigner.public, enrollment)}}
}

func runDeviceRestartWorker(t *testing.T, input deviceRestartFixture) []byte {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	childCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^"+t.Name()+"$", "stage9-reopen-fixture")
	cmd.Stdin = bytes.NewReader(raw)
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("restart %d failed: %v: %s", input.Sequence, err, output)
	}
	return output
}

func reopenDeviceFixture(t *testing.T, open func(deviceRestartFixture) (EnrollmentStateStore, error), build func(context.Context, HTTPRuntimeConfig, deviceRestartFixture) (*ClientRuntime, error)) {
	var f deviceRestartFixture
	if json.NewDecoder(os.Stdin).Decode(&f) != nil || !strings.HasPrefix(f.Endpoint, "https://127.0.0.1:") {
		t.Fatal("invalid restart fixture")
	}
	ctx := context.Background()
	store, err := open(f)
	if err != nil {
		t.Fatal(err)
	}
	device, found, err := store.Load(ctx)
	if err != nil || !found || device != f.Device {
		t.Fatal("changed identity")
	}
	cert, err := x509.ParseCertificate(f.Certificate)
	if err != nil || len(cert.DNSNames) == 0 {
		t.Fatal("fixture certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	issuers, err := NewStaticIssuerResolver(f.Issuers)
	if err != nil {
		t.Fatal(err)
	}
	floors := NewMemoryGenerationFloorStore(1024)
	if err := floors.StoreHigher(ctx, f.Floor); err != nil {
		t.Fatal(err)
	}
	ids := &runtimeRequestIDs{}
	ids.next.Store(f.Sequence)
	cfg := HTTPRuntimeConfig{Provider: HTTPProviderConfig{
		Endpoint: f.Endpoint, TLSConfig: &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0], MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13},
		SourceOperator: f.Fresh.SourceOperator, Profile: f.Fresh.Profile, ResultIssuers: issuers, RequestIDs: ids,
		Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: func() uint64 { return acpTestNow }},
		EnrollmentIssuers: issuers, EnrollmentStore: store, Floors: floors, Checkpoints: runtimeCheckpointVerifier{}, Observer: noopObserver{}}
	client, err := build(ctx, cfg, f)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	f.Fresh.AfterGeneration, f.Fresh.AfterCheckpoint = f.Floor.Generation, f.Floor.Checkpoint
	if client.Ready() {
		t.Fatal("inherited readiness")
	}
	if _, err = client.Acquire(ctx, AcquireRequest{}); !errors.Is(err, ErrNotReady) {
		t.Fatal("inherited grant admission", err)
	}
	err = client.StartPersisted(ctx, f.Fresh)
	if f.RejectStartup {
		if err == nil || client.Ready() {
			t.Fatal("invalid restart admitted", err)
		}
		if _, err = client.Acquire(ctx, AcquireRequest{}); !errors.Is(err, ErrNotReady) {
			t.Fatal("invalid restart allowed acquisition", err)
		}
		fmt.Fprintln(os.Stdout, "denied")
		return
	}
	if err != nil || !client.Ready() {
		t.Fatal("freshness", err)
	}
	next, err := floors.Load(ctx, f.Fresh.SourceOperator, f.Fresh.Profile)
	if err != nil || json.NewEncoder(os.Stdout).Encode(next) != nil {
		t.Fatal("missing fixture floor")
	}
}
