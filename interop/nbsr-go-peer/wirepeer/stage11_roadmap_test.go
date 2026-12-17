//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRoadmapStage11CLIToOrigin(t *testing.T) {
	python, root := os.Getenv("NBSR_ROADMAP_PYTHON"), os.Getenv("NBSR_ROADMAP_ROOT")
	if python == "" || root == "" {
		t.Skip("explicit local Stage 11 integration only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	dir := t.TempDir()
	var expected [32]byte
	issuer := func(_ uint64, proof ed25519.PublicKey) (ingressPolicy, []byte, error) {
		pol, wire, err := issueRoadmapCLI(t, ctx, dir, python, root, proof)
		expected = pol.digest
		return pol, wire, err
	}
	pair, err := openFixtureIngress(ctx, dir, uint64(time.Now().Unix()), false, issuer)
	if err != nil {
		t.Fatal(err)
	}
	defer pair.Close()
	if expected == ([32]byte{}) || pair.grantHash != expected {
		t.Fatal("gateway did not pin CLI grant")
	}
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "OK")
	}))
	defer origin.Close()
	for _, x := range [][2]string{{FixtureConnect, FixtureAccepted}, {FixtureRequest, FixtureOK}} {
		b := make([]byte, len(x[0]))
		if _, err := io.ReadFull(pair.Edge, b); err != nil || string(b) != x[0] {
			t.Fatalf("workload bytes: %v", err)
		}
		if x[0] == FixtureRequest {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := origin.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(io.LimitReader(resp.Body, 3))
			resp.Body.Close()
			if err != nil || resp.StatusCode != 200 || string(raw) != "OK" {
				t.Fatal("synthetic origin request not confirmed")
			}
		}
		if _, err := io.WriteString(pair.Edge, x[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := pair.Finish(); err != nil || hits.Load() != 1 {
		t.Fatalf("client or origin missing: hits=%d err=%v", hits.Load(), err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("temporary fixture files remained")
	}
	t.Logf("CLI grant digest=%x; one synthetic origin request", expected)
}

const roadmapFixtureIssuerHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

func issueRoadmapCLI(t *testing.T, ctx context.Context, dir, python, root string, proof ed25519.PublicKey) (ingressPolicy, []byte, error) {
	t.Helper()
	path := filepath.Join(dir, "stage11-grant.cose")
	cmd := exec.CommandContext(ctx, python, "-B", "-m", "scripts.roadmap_grant", "--fixture-only", "--stage11-profile", "--service", serviceName,
		"--client-key-hex", hex.EncodeToString(proof), "--ttl-seconds", "30", "--output", path)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("stage11 fixture CLI: %v", err)
	}
	defer func() {
		if err := os.Remove(path); err != nil {
			t.Errorf("fixture cleanup: %v", err)
		}
	}()
	var receipt struct {
		Status           string `json:"status"`
		Digest           string `json:"grant_sha256"`
		Epoch            uint64 `json:"not_before"`
		RuntimeAuthority bool   `json:"runtime_authority"`
	}
	if err := json.Unmarshal(out, &receipt); err != nil || receipt.Status != "ISSUED_TEST_GRANT" || receipt.Epoch == 0 || receipt.RuntimeAuthority {
		t.Fatal("invalid CLI receipt")
	}
	wire, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(wire)
	if receipt.Digest != hex.EncodeToString(expected[:]) {
		t.Fatal("CLI receipt does not match staged grant")
	}
	// Pinned public test-vector issuer, never supplied by the workload.
	pub, err := hex.DecodeString(roadmapFixtureIssuerHex)
	if err != nil {
		t.Fatal(err)
	}
	return ingressPolicy{now: receipt.Epoch, issuer: pub, proof: proof, digest: expected}, wire, nil
}

func TestRoadmapStage11CLIGatewayPolicy(t *testing.T) {
	python, root := os.Getenv("NBSR_ROADMAP_PYTHON"), os.Getenv("NBSR_ROADMAP_ROOT")
	if python == "" || root == "" {
		t.Skip("explicit local Stage 11 integration only")
	}
	for _, name := range []string{"allowed", "missing-grant", "wrong-workload", "at-expiry"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			p, wire, err := issueRoadmapCLI(t, ctx, t.TempDir(), python, root, pub)
			if err != nil {
				t.Fatal(err)
			}
			if name == "wrong-workload" {
				pub, key, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				p.proof = pub
			}
			if name == "at-expiry" {
				p.now += 30
			}
			session := &TransportSession{config: TransportSessionConfig{
				SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(),
				DestinationEdge: ingressName, ProofPublicKey: [32]byte(pub),
			}}
			if _, err := rand.Read(session.edgeNonce[:]); err != nil {
				t.Fatal(err)
			}
			hello := buildClientHello(session.config)
			open, _, err := buildRouteOpen(ctx, session, ServiceChannelConfig{
				RequestID: randomFixtureID(), ChannelID: randomFixtureID(), ExactRouteGrant: wire,
				IssuerPublicKey: [32]byte(p.issuer), IssuerKID: []byte("stage11-fixture"), OpenedAt: p.now,
				SignProof: func(_ context.Context, raw []byte) ([]byte, error) { return ed25519.Sign(key, raw), nil },
			})
			if err != nil {
				t.Fatalf("case did not reach gateway policy: %v", err)
			}
			if name == "missing-grant" {
				delete(open.Body, 2)
			}
			reply, err := p.verify(hello, open, session.edgeNonce[:])
			if name == "allowed" {
				if err != nil || reply.MessageType != RouteAccept {
					t.Fatalf("valid CLI grant not accepted: %v", err)
				}
			} else if !errors.Is(err, errIngress) || reply.MessageType == RouteAccept {
				t.Fatalf("policy did not fail closed: %v", err)
			}
		})
	}
}
