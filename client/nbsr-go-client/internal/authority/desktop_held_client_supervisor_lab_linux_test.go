//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHeldSupervisorAdmissionOneUse(t *testing.T) {
	owner, proof := [32]byte{1}, [32]byte{2}
	for _, tc := range []struct {
		name          string
		owner, proof  [32]byte
		gatewayReject bool
		malformed     bool
		wantAck       bool
		wantCalls     int
	}{
		{"valid", owner, proof, false, false, true, 1},
		{"wrong_owner", [32]byte{3}, proof, false, false, false, 0},
		{"wrong_proof", owner, [32]byte{4}, false, false, false, 0},
		{"gateway_rejects", owner, proof, true, false, false, 1},
		{"malformed", owner, proof, false, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			in, writer, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer in.Close()
			defer writer.Close()
			reader, out, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer reader.Close()
			defer out.Close()
			q := heldAdmissionRequest{Owner: tc.owner, Proof: tc.proof, Leaf: []byte{3}, Wire: []byte{4}}
			if tc.malformed {
				_, e = writer.WriteString("{}\n")
			} else {
				e = json.NewEncoder(writer).Encode(q)
			}
			if e != nil {
				t.Fatal(e)
			}
			calls := 0
			admit := func(_ context.Context, req heldAdmissionRequest) error {
				calls++
				if req.Owner != owner || req.Proof != proof || sha256.Sum256(req.Wire) != sha256.Sum256(q.Wire) {
					t.Fatal("incorrect supervisor request")
				}
				if tc.gatewayReject {
					return ErrPolicyDenied
				}
				return nil
			}
			e = serveHeldSupervisorAdmission(ctx, in, out, owner, proof, admit)
			if (e == nil) != tc.wantAck || calls != tc.wantCalls {
				t.Fatalf("unexpected admission status: err=%v calls=%d", e, calls)
			}
			if e = reader.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
				t.Fatal(e)
			}
			var ack heldAdmissionReply
			e = json.NewDecoder(reader).Decode(&ack)
			if tc.wantAck {
				if e != nil || !ack.Accepted || ack.Owner != owner || ack.Digest != sha256.Sum256(q.Wire) {
					t.Fatal("not exact ACK")
				}
			} else if e != io.EOF {
				t.Fatalf("denial must close without ACK: %v", e)
			}
			if serveHeldSupervisorAdmission(ctx, in, out, owner, proof, admit) == nil || calls != tc.wantCalls {
				t.Fatal("admission lane reused")
			}
		})
	}
}

func TestHeldSupervisorLaunchRejectsUnpinnedOrCancelled(t *testing.T) {
	root := idempotencyTestRoot(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	invalid := commissionedPinnedWorker{Path: root + "/nbsr-commissioned-client-lab"}
	if child, e := startHeldSupervisorClient(ctx, invalid, root); e == nil || child != nil {
		t.Fatal("invalid worker was launched")
	}
	cancel()
	if child, e := startHeldSupervisorClient(ctx, invalid, root); e == nil || child != nil {
		t.Fatal("cancelled launch accepted")
	}
	entries, e := os.ReadDir(root)
	if e != nil || len(entries) != 0 {
		t.Fatal("failed launch modified private root", e)
	}
}

func TestHeldSupervisorOpenReplyIsPublic(t *testing.T) {
	response := heldClientReply{Seq: 3, State: "application_open", Stream: &wirepeer.HeldLabStreamIdentity{Session: [16]byte{1}, Channel: [16]byte{2}, Stream: 4}}
	if _, e := heldSupervisorOpenReceipt(response, 3); e != nil {
		t.Fatal(e)
	}
	cases := []heldClientReply{response, response, response, response, response}
	cases[0].Seq = 4
	cases[1].Public = &heldClientPublic{}
	cases[2].Marker = "M"
	cases[3].Stream = nil
	cases[4].Stream = &wirepeer.HeldLabStreamIdentity{}
	for i, r := range cases {
		if _, e := heldSupervisorOpenReceipt(r, 3); e == nil {
			t.Fatalf("bad public receipt %d", i)
		}
	}
}

func TestHeldSupervisorPublicFrameNeverAcceptsRouteOrAdmin(t *testing.T) {
	for _, op := range []string{"open", "read", "additional", "quit"} {
		raw := fmt.Sprintf("{\"Seq\":2,\"Op\":%q}\n", op)
		got, e := readHeldSupervisorPublicFrame(bufio.NewReader(strings.NewReader(raw)), 2)
		if e != nil || got.Seq != 2 || got.Op != op {
			t.Fatal("valid public operation", op, e)
		}
	}
	bad := []string{
		"{\"Seq\":1,\"Op\":\"open\"}\n",
		"{\"Seq\":2,\"Op\":\"grant\"}\n",
		"{\"Seq\":2,\"Op\":\"revoke\"}\n",
		"{\"Seq\":2,\"Op\":\"app_open\"}\n",
		"{\"Seq\":2,\"Op\":\"open\",\"Gateway\":{}}\n",
		"{\"Seq\":2,\"Op\":\"additional\",\"Trace\":\"chosen\"}\n",
		"{\"Seq\":2,\"Op\":\"open\",\"Wire\":\"AA==\"}\n",
		"{\"Seq\":2,\"Seq\":2,\"Op\":\"open\"}\n",
	}
	for _, raw := range bad {
		if _, e := readHeldSupervisorPublicFrame(bufio.NewReader(strings.NewReader(raw)), 2); e == nil {
			t.Fatal("unsafe public frame accepted")
		}
	}
}

func TestHeldSupervisorPublicObservationsPreserveOriginalStream(t *testing.T) {
	stream := wirepeer.HeldLabStreamIdentity{Session: [16]byte{1}, Channel: [16]byte{2}, Stream: 4}
	other := stream
	other.Stream = 8
	moved := stream
	moved.Channel[0] = 9
	q := func(seq uint64, state, marker string, ids *wirepeer.HeldLabStreamIdentity) heldClientReply {
		return heldClientReply{Seq: seq, State: state, Marker: marker, Stream: ids}
	}
	var s heldSupervisorPublicState
	if s.permit("read") || s.permit("additional") || !s.permit("open") {
		t.Fatal("invalid initial state")
	}
	if e := s.observe("open", q(1, "application_open", "", &stream), 1); e != nil {
		t.Fatal(e)
	}
	if e := s.observe("read", q(2, "application_data", "Q", &stream), 2); e == nil {
		t.Fatal("unordered marker accepted")
	}
	if e := s.observe("read", q(2, "application_data", "M", &moved), 2); e == nil {
		t.Fatal("different original accepted")
	}
	if e := s.observe("read", q(2, "application_data", "M", &stream), 2); e != nil {
		t.Fatal(e)
	}
	if s.permit("open") || s.permit("additional") {
		t.Fatal("invalid action while held")
	}
	if e := s.observe("read", q(3, "application_data", "Q", &stream), 3); e != nil {
		t.Fatal(e)
	}
	if e := s.observe("additional", q(4, "application_additional", "", &stream), 4); e == nil {
		t.Fatal("same stream treated as additional")
	}
	if e := s.observe("additional", q(4, "application_additional", "", &other), 4); e != nil {
		t.Fatal(e)
	}
	if s.permit("additional") || s.permit("read") || s.permit("open") {
		t.Fatal("application reused")
	}
	if e := s.observe("quit", q(5, "disconnected", "", nil), 5); e != nil || s.permit("quit") {
		t.Fatal("quit not terminal")
	}
	var revoked heldSupervisorPublicState
	if e := revoked.observe("open", q(1, "application_open", "", &stream), 1); e != nil {
		t.Fatal(e)
	}
	if e := revoked.observe("read", q(2, "application_revoked", "remote_reset", &stream), 2); e != nil {
		t.Fatal(e)
	}
	if revoked.permit("additional") || revoked.permit("open") || revoked.permit("read") {
		t.Fatal("revoked stream remained eligible for observation")
	}
}

func TestHeldSupervisorPublicLaneNeverReturnsPrivateFields(t *testing.T) {
	for _, tc := range []struct {
		name, request string
		private       bool
		wantCalls     int
		wantOK        bool
	}{
		{"normal", "{\"Seq\":1,\"Op\":\"open\"}\n{\"Seq\":2,\"Op\":\"quit\"}\n", false, 2, true},
		{"admin", "{\"Seq\":1,\"Op\":\"grant\"}\n", false, 0, false},
		{"private_reply", "{\"Seq\":1,\"Op\":\"open\"}\n", true, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			in, w, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer in.Close()
			defer w.Close()
			r, out, e := os.Pipe()
			if e != nil {
				t.Fatal(e)
			}
			defer r.Close()
			defer out.Close()
			if _, e = w.WriteString(tc.request); e != nil {
				t.Fatal(e)
			}
			calls := 0
			handle := func(_ context.Context, op string) (heldClientReply, uint64, error) {
				calls++
				seq := uint64(10 + calls)
				v := heldClientReply{Seq: seq, State: "application_open", Stream: &wirepeer.HeldLabStreamIdentity{Session: [16]byte{1}, Channel: [16]byte{2}, Stream: 4}}
				if op == "quit" {
					v = heldClientReply{Seq: seq, State: "disconnected"}
				}
				if tc.private {
					v.Public = &heldClientPublic{}
				}
				return v, seq, nil
			}
			e = serveHeldSupervisorPublic(ctx, in, out, handle)
			if (e == nil) != tc.wantOK || calls != tc.wantCalls {
				t.Fatalf("result=%v calls=%d", e, calls)
			}
			if e = r.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
				t.Fatal(e)
			}
			dec := json.NewDecoder(r)
			var reply heldClientReply
			if !tc.wantOK {
				if e = dec.Decode(&reply); e != io.EOF {
					t.Fatal("invalid request/reply exposed public result", e)
				}
				return
			}
			if e = dec.Decode(&reply); e != nil || reply.Seq != 1 || reply.State != "application_open" || reply.Public != nil {
				t.Fatal("invalid open observation", e)
			}
			if e = dec.Decode(&reply); e != nil || reply.Seq != 2 || reply.State != "disconnected" {
				t.Fatal("invalid quit observation", e)
			}
			if e = dec.Decode(&reply); e != io.EOF {
				t.Fatal("unexpected extra output", e)
			}
		})
	}
}

func TestHeldSupervisorFrontendRejectsUnpinnedOrAliasedPipes(t *testing.T) {
	root := idempotencyTestRoot(t)
	// Go's test-owned leaf mode depends on the runner umask. The real
	// launcher requires a private 0700 package root; never relax that check.
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal("make owned frontend fixture private", e)
	}
	pins := heldSupervisorFrontendPins{Root: root}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	r2, w2, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r2.Close()
	defer w2.Close()
	if cmd, e := newHeldSupervisorFrontendCommand(t.Context(), pins, "headless", "", r, w2); e == nil || cmd != nil {
		t.Fatal("missing pins accepted")
	}
	for name, contents := range map[string]string{"held_desktop_control.py": "# synthetic frontend\n", "pairing_https.py": "# synthetic helper\n"} {
		if e := os.WriteFile(filepath.Join(root, name), []byte(contents), 0600); e != nil {
			t.Fatal(e)
		}
	}
	pins.Frontend = sha256.Sum256([]byte("# synthetic frontend\n"))
	pins.Pairing = sha256.Sum256([]byte("# synthetic helper\n"))
	if cmd, e := newHeldSupervisorFrontendCommand(t.Context(), pins, "headless", "", r, w); e == nil || cmd != nil {
		t.Fatal("aliased pipes accepted")
	}
	if cmd, e := newHeldSupervisorFrontendCommand(t.Context(), pins, "admin", "", r, w2); e == nil || cmd != nil {
		t.Fatal("admin mode accepted")
	}
	if cmd, e := newHeldSupervisorFrontendCommand(t.Context(), pins, "view", "host:0", r, w2); e == nil || cmd != nil {
		t.Fatal("remote display accepted")
	}
	if e := os.Chmod(root, 0755); e != nil {
		t.Fatal(e)
	}
	if cmd, e := newHeldSupervisorFrontendCommand(t.Context(), pins, "headless", "", r, w2); e == nil || cmd != nil {
		t.Fatal("nonprivate package root accepted")
	}
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	cmd, e := newHeldSupervisorFrontendCommand(t.Context(), pins, "headless", "", r, w2)
	if e != nil || cmd == nil || len(cmd.ExtraFiles) != 2 {
		t.Fatal("valid public launch unavailable", e)
	}
	// Mutation after Go pinning must be rejected by the isolated Python loader
	// before execution; this synthetic source would otherwise print a marker.
	if e := os.WriteFile(filepath.Join(root, "pairing_https.py"), []byte("print('UNVERIFIED')\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if out, e := cmd.Output(); e == nil || len(out) != 0 {
		t.Fatal("changed source executed")
	}
}

func TestHeldSupervisorFrontendLaunchRequiresPublicOnlyMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	root := idempotencyTestRoot(t)
	// Go's test-owned leaf mode depends on the runner umask. The real
	// launcher requires a private 0700 package root; never relax that check.
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal("make owned frontend fixture private", e)
	}
	for name, contents := range map[string]string{"held_desktop_control.py": "# synthetic frontend\n", "pairing_https.py": "# synthetic helper\n"} {
		if e := os.WriteFile(filepath.Join(root, name), []byte(contents), 0600); e != nil {
			t.Fatal(e)
		}
	}
	pins := heldSupervisorFrontendPins{Root: root, Frontend: sha256.Sum256([]byte("# synthetic frontend\n")), Pairing: sha256.Sum256([]byte("# synthetic helper\n"))}
	handle := func(context.Context, string) (heldClientReply, uint64, error) {
		return heldClientReply{}, 0, ErrBindingMismatch
	}
	if p, e := startHeldSupervisorFrontend(ctx, pins, "headless", "", nil, nil, handle); e != ErrInvalidAuthority || p != nil {
		t.Fatal("headless launch without public host pipes accepted")
	}
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	if p, e := startHeldSupervisorFrontend(ctx, pins, "headless", "", r, w, handle); e != ErrInvalidAuthority || p != nil {
		t.Fatal("aliased host pipes accepted")
	}
	if p, e := startHeldSupervisorFrontend(ctx, pins, "view", ":0", r, w, handle); e != ErrInvalidAuthority || p != nil {
		t.Fatal("view accepted host pipes")
	}
	cancel()
	if p, e := startHeldSupervisorFrontend(ctx, pins, "view", ":0", nil, nil, handle); e != ErrInvalidAuthority || p != nil {
		t.Fatal("cancelled GUI launch accepted")
	}
}
