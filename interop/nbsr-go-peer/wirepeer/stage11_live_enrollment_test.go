//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type pairingOutput struct {
	strings.Builder
	code chan string
}

func (o *pairingOutput) Write(p []byte) (int, error) {
	n, err := o.Builder.Write(p)
	if token := regexp.MustCompile("PAIR_CODE=([0-9]{8})").FindSubmatch(p); len(token) == 2 {
		o.code <- string(token[1])
	}
	return n, err
}
func TestLiveEnrollmentOnRunningGateway(t *testing.T) {
	in, send := io.Pipe()
	defer in.Close()
	defer send.Close()
	out := &pairingOutput{code: make(chan string, 1)}
	go func() {
		defer send.Close()
		_, _ = io.WriteString(send, "status\nprobe C\ngrant C service.example\npair C\npending\n")
		select {
		case code := <-out.code:
			wrong := "00000000"
			if code == wrong {
				wrong = "00000001"
			}
			_, _ = fmt.Fprintf(send, "approve C %s\nprobe C\napprove C %s\napprove C %s\nprobe C\ngrant C other.example\ngrant C service.example\nrevoke C\nrestart\nexit\n", wrong, code, code)
		case <-time.After(3 * time.Second):
		}
	}()
	if err := runLiveEnrollmentLab(t, in, out); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, marker := range []string{
		"C=absent", "C denied before origin", "C must enroll first",
		"Test User | device C | pending | fingerprint=", "Pairing rejected", "No pending pairing",
		"C enrolled; no access", "service not enabled in this lab", "C grant active; gateway unchanged",
		"C active stream reset; C new request denied; B same stream complete",
		"C remains revoked; stale revision rejected", "cleanup=true",
	} {
		if !strings.Contains(s, marker) {
			t.Errorf("missing %q", marker)
		}
	}
	if strings.Count(s, "C denied before origin") != 3 {
		t.Fatal("C did not stay denied before grant")
	}
}

func TestLivePairingIsBoundExpiringAndOneUse(t *testing.T) {
	now := time.Now()
	install := randomFixtureID()
	gw, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	c, err := makeLiveClient(t.TempDir(), "c", gw)
	if err != nil {
		t.Fatal(err)
	}
	p, code, err := newLiveLabPairing(now, install, c)
	if err != nil {
		t.Fatal(err)
	}
	if p.approve(now, randomFixtureID(), code) {
		t.Fatal("different installation accepted")
	}
	if !p.approve(now, install, code) {
		t.Fatal("matching device proof and code denied")
	}
	if p.approve(now, install, code) {
		t.Fatal("code accepted twice")
	}
	p, code, err = newLiveLabPairing(now, install, c)
	if err != nil {
		t.Fatal(err)
	}
	if p.approve(now.Add(time.Minute), install, code) {
		t.Fatal("expired code accepted")
	}
	p, code, err = newLiveLabPairing(now, install, c)
	if err != nil {
		t.Fatal(err)
	}
	other, err := makeLiveClient(t.TempDir(), "other", gw)
	if err != nil {
		t.Fatal(err)
	}
	p.leaf = other.tls.Leaf.Raw
	if p.approve(now, install, code) {
		t.Fatal("different certificate accepted")
	}
	p, code, err = newLiveLabPairing(now, install, c)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "00000000"
	if code == wrong {
		wrong = "00000001"
	}
	for i := 0; i < 3; i++ {
		if p.approve(now, install, wrong) {
			t.Fatal("wrong code accepted")
		}
	}
	if p.approve(now, install, code) {
		t.Fatal("code accepted after attempts exhausted")
	}
}

func TestLiveEnrollmentRequiresExplicitOperations(t *testing.T) {
	var out strings.Builder
	if err := runLiveEnrollmentLab(t, strings.NewReader("enroll B\ngrant C other.example\nexit\n"), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "grant active") || !strings.Contains(out.String(), "cleanup=true") {
		t.Fatal(out.String())
	}
}

func TestLiveEnrollmentTerminalWorker(t *testing.T) {
	if os.Getenv("NBSR_LIVE_ENROLLMENT_LAB_WORKER") != "1" {
		t.Skip("only the isolated lab CLI starts this terminal")
	}
	if err := runLiveEnrollmentLab(t, os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}

func TestLiveEnrollmentRetainedFloorLoadsLatest(t *testing.T) {
	dir := t.TempDir()
	var first, latest [32]byte
	first[0], latest[0] = 1, 3
	if err := os.WriteFile(filepath.Join(dir, "1"), first[:], 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "3"), latest[:], 0600); err != nil {
		t.Fatal(err)
	}
	got, digest, err := readLiveLabFloor(dir)
	if err != nil || got != 3 || digest != latest {
		t.Fatalf("wrong retained floor: %d %x %v", got, digest, err)
	}
	if err = os.WriteFile(filepath.Join(dir, "4"), []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readLiveLabFloor(dir); err == nil {
		t.Fatal("incomplete retained floor accepted")
	}
}

func TestLiveEnrollmentRejectsExpiredAndUntrustedPolicy(t *testing.T) {
	pub, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	g := &liveLabGate{operator: pub, installation: randomFixtureID(), floor: t.TempDir()}
	signed := func(s liveSnapshot) []byte {
		raw, _ := json.Marshal(s)
		return ed25519.Sign(signer, append([]byte(liveLabTag), raw...))
	}
	original := liveSnapshot{Installation: g.installation, Service: serviceName, Revision: 1, Expires: time.Now().Add(time.Minute).Unix()}
	if err = g.apply(original, signed(original)); err != nil {
		t.Fatal(err)
	}
	next := original
	next.Revision = 2
	if err = g.apply(next, signed(original)); err == nil {
		t.Fatal("unauthenticated policy accepted")
	}
	next.Expires = time.Now().Add(-time.Second).Unix()
	if err = g.apply(next, signed(next)); err == nil {
		t.Fatal("expired policy accepted")
	}
	next.Expires = original.Expires
	next.Service = "other.example"
	if err = g.apply(next, signed(next)); err == nil {
		t.Fatal("changed service accepted")
	}
	revision, _, err := readLiveLabFloor(g.floor)
	if err != nil || revision != 1 {
		t.Fatalf("rejected change advanced the floor: %d %v", revision, err)
	}
}

// Test-side upstream reuses the pairing acceptance sequence with a distinct
// lab application. The independent receipt count includes B, C, and B again.
func TestLiveEnrollmentSeparatesAppOriginReceipts(t *testing.T) {
	var hits atomic.Int32
	payload := "P" + strings.Repeat("synthetic", 4) + "Q"
	origin := &liveLabOrigin{
		fetch:    func(ctx context.Context) ([]byte, error) { hits.Add(1); return []byte(payload), nil },
		expected: sha256.Sum256([]byte(payload)),
	}
	in, send := io.Pipe()
	defer in.Close()
	defer send.Close()
	out := &pairingOutput{code: make(chan string, 1)}
	go func() {
		defer send.Close()
		_, _ = fmt.Fprintln(send, "pair C")
		select {
		case code := <-out.code:
			_, _ = fmt.Fprintf(send, "probe C\napprove C %s\nprobe C\ngrant C service.example\nrevoke C\nrestart\nexit\n", code)
		case <-time.After(3 * time.Second):
		}
	}()
	if err := runLiveEnrollmentLabWithOrigin(t, in, out, origin); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 3 || !strings.Contains(out.String(), "C grant active; gateway unchanged") {
		t.Fatal("unexpected synthetic origin receipts")
	}
}

func TestLiveEnrollmentUbuntuOriginWorker(t *testing.T) {
	if os.Getenv("NBSR_LIVE_ENROLLMENT_UBUNTU_WORKER") != "1" {
		t.Skip("explicit two-host lab harness required")
	}
	address, err := netip.ParseAddrPort(os.Getenv("NBSR_LIVE_ENROLLMENT_FORWARD"))
	expected, hexErr := hex.DecodeString(os.Getenv("NBSR_LIVE_ENROLLMENT_EXPECTED_SHA"))
	prefix := []byte(os.Getenv("NBSR_LIVE_ENROLLMENT_EXPECTED_PREFIX"))
	token := os.Getenv("NBSR_LIVE_ENROLLMENT_RECEIPT_TOKEN")
	tokenBytes, tokenErr := hex.DecodeString(token)
	if err != nil || address.Addr() != netip.MustParseAddr("127.0.0.1") || address.Port() < 1024 ||
		hexErr != nil || len(expected) != 32 || len(prefix) != 17 || tokenErr != nil || len(tokenBytes) != 16 {
		t.Fatal("invalid private two-host test boundary")
	}
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	origin := &liveLabOrigin{expected: [32]byte(expected), prefix: prefix,
		fetch: func(ctx context.Context) ([]byte, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address.String()+"/lab-origin", nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("X-NBSR-Lab-Token", token)
			resp, err := client.Do(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				return nil, errLiveLab
			}
			return io.ReadAll(io.LimitReader(resp.Body, 1025))
		}}
	if err = runLiveEnrollmentLabWithOrigin(t, os.Stdin, os.Stdout, origin); err != nil {
		t.Fatal(err)
	}
	fmt.Printf("UBUNTU_ORIGIN_BODY_AND_CONTINUITY_VERIFIED sha256=%x\n", origin.expected)
}
