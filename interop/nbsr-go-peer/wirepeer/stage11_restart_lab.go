//go:build roadmap_join && connector_development && stage6_quic && stage11_quic && roadmap_restart_lab

// Explicit lab opt-in only. Not part of any deployment profile.
package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

const restartWorkerEnv = "NBSR_STAGE11_OWNED_RESTART_WORKER"

type restartLabEvidence struct {
	pids, authorityPIDs     [2]int
	before, after           [2]int32
	explicitlyDenied        bool
	unavailableDidNotListen bool
	staleDidNotListen       bool
	wrongAppDidNotListen    bool
}

func assertRestartLab(t *testing.T, got restartLabEvidence) {
	t.Helper()
	if got.pids[0] <= 0 || got.pids[1] <= 0 || got.pids[0] == got.pids[1] {
		t.Fatal("expected two distinct gateway worker processes")
	}
	if got.before != [2]int32{1, 1} || got.after != [2]int32{0, 1} || !got.explicitlyDenied {
		t.Fatalf("unexpected application receipts before=%v after=%v denied=%v", got.before, got.after, got.explicitlyDenied)
	}
	if !got.unavailableDidNotListen {
		t.Fatal("gateway opened a listener without current authority")
	}
	if !got.staleDidNotListen {
		t.Fatal("gateway opened a listener below the retained authority revision")
	}
	if !got.wrongAppDidNotListen {
		t.Fatal("gateway opened a listener for the wrong application")
	}
	if got.authorityPIDs[0] <= 0 || got.authorityPIDs[1] <= 0 || got.authorityPIDs[0] == got.authorityPIDs[1] {
		t.Fatal("expected distinct authority worker processes")
	}
	t.Logf("NBSR_LAB_RESTART first_pid=%d second_pid=%d before=1,1 after=0,1 A=denied unavailable=listeners_closed stale=listeners_closed authority_pid=%d recovered_authority_pid=%d",
		got.pids[0], got.pids[1], got.authorityPIDs[0], got.authorityPIDs[1])
}

type restartLabView struct {
	EnrolledProfile      bool
	Challenge            [32]byte
	Origin               netip.AddrPort
	Grants               [2][32]byte
	Revision, ValidUntil uint64
	RevokedA             bool
	Signature            []byte
}

func (v restartLabView) signingBytes() []byte {
	b := []byte("NBSR-STAGE11-RESTART-LAB-v2\x00")
	b = append(b, v.Challenge[:]...)
	addr := v.Origin.Addr().As16()
	b = append(b, addr[:]...)
	b = binary.BigEndian.AppendUint16(b, v.Origin.Port())
	b = append(b, v.Grants[0][:]...)
	b = append(b, v.Grants[1][:]...)
	b = binary.BigEndian.AppendUint64(b, v.Revision)
	b = binary.BigEndian.AppendUint64(b, v.ValidUntil)
	if v.EnrolledProfile {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	if v.RevokedA {
		return append(b, 1)
	}
	return append(b, 0)
}

// Synthetic state only; signing workers restore a separate fixture snapshot.
type restartLabAuthority struct {
	enrolledProfile bool
	origin          netip.AddrPort
	signer          ed25519.PrivateKey
	grants          [2][32]byte
	revision        uint64
	revokedA        bool
}

func (a *restartLabAuthority) revoke(digest [32]byte) bool {
	if digest != a.grants[0] || a.revokedA {
		return false
	}
	a.revision++
	a.revokedA = true
	return true
}

func (a *restartLabAuthority) view(nonce [32]byte, now uint64) restartLabView {
	v := restartLabView{Challenge: nonce, Origin: a.origin, Grants: a.grants, Revision: a.revision, ValidUntil: now + 8, RevokedA: a.revokedA, EnrolledProfile: a.enrolledProfile}
	v.Signature = ed25519.Sign(a.signer, v.signingBytes())
	return v
}

type restartLabBootstrap struct {
	EnrolledProfile bool
	WallIssued      uint64
	PublicKey       ed25519.PublicKey
	Floor           uint64
	Grants          [2][32]byte
	Issuers, Proofs [2]ed25519.PublicKey
	Now             uint64
	Origin          netip.AddrPort
}

func (b restartLabBootstrap) verify(v restartLabView, nonce [32]byte, now uint64) bool {
	return len(b.PublicKey) == ed25519.PublicKeySize && b.Floor != 0 &&
		nonce != ([32]byte{}) && v.Challenge == nonce && b.Origin.IsValid() && v.Origin == b.Origin &&
		v.EnrolledProfile == b.EnrolledProfile && v.Grants == b.Grants && b.Grants[0] != b.Grants[1] &&
		v.Revision == b.Floor && v.ValidUntil > now && v.ValidUntil-now <= 8 &&
		ed25519.Verify(b.PublicKey, v.signingBytes(), v.Signature)
}

func (b restartLabBootstrap) policy(i int) ingressPolicy {
	policy := ingressPolicy{now: b.Now, issuer: b.Issuers[i], proof: b.Proofs[i], digest: b.Grants[i]}
	if b.EnrolledProfile {
		scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b",
			"service.internal", "nbsr-roadmap-test-route", 443}
		policy.scope = &scope
	}
	return policy
}

type restartLabReady struct {
	PID       int
	Listening bool
	Endpoints [2]Readiness
}

// The separate worker owns the lab gateway sockets, not the signing authority.
// The bootstrap is introduced on a private inherited pipe and is not read from
// a saved gateway snapshot. There is no deployable entry point.
func RoadmapRestartLabWorker(t *testing.T) {
	if os.Getenv(restartWorkerEnv) == "authority" {
		restartAuthorityWorker(t)
		return
	}
	if os.Getenv(restartWorkerEnv) != "1" {
		t.Skip("private subprocess only")
	}
	in := json.NewDecoder(io.LimitReader(os.Stdin, 8192))
	in.DisallowUnknownFields()
	out := json.NewEncoder(os.Stdout)
	var b restartLabBootstrap
	if err := in.Decode(&b); err != nil || !b.Origin.IsValid() || b.Origin.Port() == 0 ||
		b.Origin.Addr() != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("invalid lab bootstrap")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	if err := out.Encode(nonce); err != nil {
		t.Fatal(err)
	}
	var v restartLabView
	now := uint64(time.Now().Unix())
	if err := in.Decode(&v); err != nil || !b.verify(v, nonce, uint64(time.Now().Unix())) ||
		b.WallIssued > now || now-b.WallIssued > 5 {
		if err := out.Encode(restartLabReady{PID: os.Getpid()}); err != nil {
			t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Unix(int64(v.ValidUntil), 0))
	defer cancel()
	dir := t.TempDir()
	var endpoints [2]*roadmapEndpoint
	ready := restartLabReady{PID: os.Getpid(), Listening: true}
	for i := range endpoints {
		if len(b.Issuers[i]) != ed25519.PublicKeySize || len(b.Proofs[i]) != ed25519.PublicKeySize {
			t.Fatal("invalid lab grant scope")
		}
		p := b.policy(i)
		e, err := newRoadmapEndpoint(filepath.Join(dir, string(rune('a'+i))), p, nil, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer e.listener.Close()
		endpoints[i], ready.Endpoints[i] = e, e.ready
	}
	if err := out.Encode(ready); err != nil {
		t.Fatal(err)
	}

	for i, e := range endpoints {
		var deny func(Envelope) bool
		if i == 0 && v.RevokedA {
			deny = func(bound Envelope) bool { return bytes.Equal(bytesValue(bound.Body[3]), b.Grants[0][:]) }
		}
		if err := restartLabServe(ctx, e, deny, b.Origin, i); err != nil {
			t.Fatalf("fixture admission failed for client %d: %v", i, err)
		}
	}
}

func restartLabServe(ctx context.Context, e *roadmapEndpoint, deny func(Envelope) bool, origin netip.AddrPort, i int) error {
	conn, s, err := e.admit(ctx, deny)
	if conn == nil {
		return errIngress
	}
	defer conn.CloseWithError(0, "")
	if deny != nil {
		if s != nil || !errors.Is(err, errFixtureRevoked) {
			return errIngress
		}
		return conn.CloseWithError(fixtureRevokedCode, "fixture grant revoked")
	}
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := s.SetDeadline(deadline); err != nil {
		return err
	}
	var token [1]byte
	if _, err := io.ReadFull(s, token[:]); err != nil || token[0] != 1 {
		return errIngress
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+origin.String()+"/"+string(rune('a'+i)), nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errIngress
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 3))
	if err != nil || string(body) != "OK" {
		return errIngress
	}
	if _, err := s.Write(body); err != nil {
		return err
	}
	if _, err := io.ReadFull(s, token[:]); err != nil || token[0] != 2 {
		return errIngress
	}
	return nil
}

func runRestartLab(t *testing.T, logicalTime uint64, wire [2][]byte, proofs [2]ed25519.PrivateKey,
	issuers [2]ed25519.PublicKey, enrolled bool) restartLabEvidence {
	t.Helper()
	var out restartLabEvidence
	authority, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var hits [2]atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := 0
		switch r.URL.RequestURI() {
		case "/a":
		case "/b":
			i = 1
		default:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		hits[i].Add(1)
		_, _ = io.WriteString(w, "OK")
	}))
	defer app.Close()
	boot := restartLabBootstrap{PublicKey: authority, Floor: 1, Origin: netip.MustParseAddrPort(app.Listener.Addr().String())}
	boot.EnrolledProfile = enrolled
	for i := range wire {
		if len(proofs[i]) != ed25519.PrivateKeySize || len(issuers[i]) != ed25519.PublicKeySize {
			t.Fatal("invalid synthetic grant fixture inputs")
		}
		boot.Grants[i], boot.Issuers[i], boot.Proofs[i] = sha256.Sum256(wire[i]), issuers[i], proofs[i].Public().(ed25519.PublicKey)
	}
	getHits := func() [2]int32 { return [2]int32{hits[0].Load(), hits[1].Load()} }
	source := restartLabAuthority{signer: signer, grants: boot.Grants, revision: 1, enrolledProfile: enrolled, origin: boot.Origin}
	run := func(view func([32]byte, uint64) restartLabView, wantListening bool) (restartLabReady, bool) {
		boot.WallIssued = uint64(time.Now().Unix())
		boot.Now = logicalTime
		if !enrolled {
			boot.Now = boot.WallIssued
		}
		ready, denied := runRestartWorker(t, boot, view, wantListening, source.revokedA, wire, proofs)
		return ready, denied
	}
	dir := t.TempDir()
	previous := persistRestartAuthority(t, filepath.Join(dir, "previous.json"), &source)
	first, _ := run(restoreRestartAuthority(t, previous, signer, &out.authorityPIDs[0]), true)
	out.pids[0], out.before = first.PID, getHits()
	// The authority process owns the monotonic state across child replacement.
	// The same A/B credentials and same app are used throughout.
	if !source.revoke(boot.Grants[0]) {
		t.Fatal("authority did not record the exact A grant")
	}
	boot.Floor++ // The retained minimum comes from the test supervisor, not the recovered snapshot.
	current := persistRestartAuthority(t, filepath.Join(dir, "current.json"), &source)
	second, denied := run(restoreRestartAuthority(t, current, signer, &out.authorityPIDs[1]), true)
	after := getHits()
	out.pids[1], out.explicitlyDenied = second.PID, denied
	out.after = [2]int32{after[0] - out.before[0], after[1] - out.before[1]}
	unavailable, _ := run(nil, false)
	out.unavailableDidNotListen = !unavailable.Listening && unavailable.Endpoints == ([2]Readiness{}) && getHits() == after
	// A correctly signed older revision still cannot satisfy the retained floor.
	stale, _ := run(restoreRestartAuthority(t, previous, signer, nil), false)
	out.staleDidNotListen = !stale.Listening && stale.Endpoints == ([2]Readiness{}) && getHits() == after
	var wrongHits atomic.Int32
	wrongApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		wrongHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer wrongApp.Close()
	wrongSource := source
	wrongSource.origin = netip.MustParseAddrPort(wrongApp.Listener.Addr().String())
	wrong := persistRestartAuthority(t, filepath.Join(dir, "wrong-app.json"), &wrongSource)
	rejected, _ := run(restoreRestartAuthority(t, wrong, signer, nil), false)
	out.wrongAppDidNotListen = !rejected.Listening && rejected.Endpoints == ([2]Readiness{}) && getHits() == after && wrongHits.Load() == 0
	t.Log("NBSR_LAB_WRONG_APP listeners_closed origin_receipts=0")
	return out
}

func runRestartWorker(t *testing.T, boot restartLabBootstrap, view func([32]byte, uint64) restartLabView, wantListening, revoked bool,
	wire [2][]byte, proofs [2]ed25519.PrivateKey) (restartLabReady, bool) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := restartLabChild(ctx, exe, "1")
	pipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	send, receive := json.NewEncoder(pipe), json.NewDecoder(io.LimitReader(output, 8192))
	if err := send.Encode(boot); err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	if err := receive.Decode(&nonce); err != nil || nonce == ([32]byte{}) {
		t.Fatal("invalid restart challenge", err)
	}
	if view != nil {
		if err := send.Encode(view(nonce, uint64(time.Now().Unix()))); err != nil {
			t.Fatal(err)
		}
	}
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	var ready restartLabReady
	if err := receive.Decode(&ready); err != nil || ready.PID != cmd.Process.Pid || ready.Listening != wantListening {
		t.Fatal("invalid gateway startup receipt", err)
	}
	denied := false
	if ready.Listening {
		for i, r := range ready.Endpoints {
			endpoint, err := netip.ParseAddrPort(r.Endpoint)
			if err != nil || endpoint.Addr() != netip.MustParseAddr("127.0.0.1") {
				t.Fatal("non-local fixture listener")
			}
			pol := boot.policy(i)
			e := roadmapEndpoint{scope: pol.routeScope(), ready: r, policy: pol, wire: wire[i], proof: proofs[i]}
			peer, wasDenied, err := restartLabRequest(ctx, &e, i == 0 && revoked)
			if peer != nil {
				defer peer.Close()
			}
			if err != nil {
				t.Fatalf("fixture request %d: %v", i, err)
			}
			denied = denied || wasDenied
		}
	}
	// Drain Go test's final status to reap the worker cleanly.
	tail, err := io.ReadAll(io.MultiReader(receive.Buffered(), io.LimitReader(output, 8192)))
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("gateway worker did not exit cleanly: %v: %.600s", err, tail)
	}
	return ready, denied
}

func restartLabRequest(ctx context.Context, e *roadmapEndpoint, expectDenied bool) (*TransportSession, bool, error) {
	peer, ch, err := e.dial(ctx)
	if expectDenied {
		var rejection *quic.ApplicationError
		if !errors.As(err, &rejection) || !rejection.Remote || rejection.ErrorCode != fixtureRevokedCode {
			return peer, false, fmt.Errorf("expected explicit remote revocation: %w", err)
		}
		return peer, true, nil
	}
	if err != nil {
		return peer, false, err
	}
	stream, err := ch.OpenFixtureStream(ctx)
	if err != nil {
		return peer, false, err
	}
	deadline, _ := ctx.Deadline()
	if err := stream.(*quic.Stream).SetDeadline(deadline); err != nil {
		return peer, false, err
	}
	if _, err := stream.Write([]byte{1}); err != nil {
		return peer, false, err
	}
	var body [2]byte
	if _, err := io.ReadFull(stream, body[:]); err != nil || string(body[:]) != "OK" {
		return peer, false, errIngress
	}
	_, err = stream.Write([]byte{2})
	return peer, false, err
}

// RunRoadmapEnrolledRestartLab joins the exact registration-issued grant to
// an isolated gateway restart rehearsal. Only the Go test worker calls this.
func RunRoadmapEnrolledRestartLab(t *testing.T, now uint64, a []byte, issued [32]byte,
	issuer ed25519.PublicKey, proof ed25519.PrivateKey, b []byte, controlProof ed25519.PrivateKey) {
	t.Helper()
	if sha256.Sum256(a) != issued || sha256.Sum256(b) == issued {
		t.Fatal("restart rehearsal must use the exact registration-issued grant and a separate control")
	}
	assertRestartLab(t, runRestartLab(t, now, [2][]byte{a, b}, [2]ed25519.PrivateKey{proof, controlProof},
		[2]ed25519.PublicKey{issuer, issuer}, true))
}
