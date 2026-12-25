//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

func TestHeldClientRealApplicationProcess(t *testing.T) {
	for _, name := range []string{"SOURCE", "GATEWAY", "PAIR", "CLIENT"} {
		if os.Getenv("NBSR_COMMISSIONED_"+name+"_BINARY_TEST") == "" {
			t.Skip("requires exact separately pinned role packages")
		}
	}
	if os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST") == "" {
		t.Skip("requires exact independently pinned retention package")
	}
	for _, target := range []int{0, 1} {
		t.Run([]string{"first", "second"}[target], func(t *testing.T) { runHeldApplicationProcess(t, target, "") })
	}
}

func TestHeldClientPublicPythonApplicationProcess(t *testing.T) {
	if os.Getenv("NBSR_HELD_PUBLIC_PYTHON_DIR") == "" {
		t.Skip("verified Linux package Python directory required")
	}
	for _, name := range []string{"SOURCE", "GATEWAY", "PAIR", "CLIENT"} {
		if os.Getenv("NBSR_COMMISSIONED_"+name+"_BINARY_TEST") == "" {
			t.Skip("exact pinned role packages required")
		}
	}
	if os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST") == "" {
		t.Skip("exact pinned independent package required")
	}
	for _, target := range []int{0, 1} {
		t.Run([]string{"first", "second"}[target], func(t *testing.T) { runHeldApplicationProcess(t, target, "headless") })
	}
}

func TestHeldClientGraphicalApplicationProcess(t *testing.T) {
	if os.Getenv("NBSR_HELD_GRAPHICAL_CAPTURE_DIR") == "" {
		t.Skip("approved isolated virtual displays required")
	}
	if os.Getenv("NBSR_HELD_GRAPHICAL_DISPLAY_0") == os.Getenv("NBSR_HELD_GRAPHICAL_DISPLAY_1") || os.Getenv("NBSR_HELD_GRAPHICAL_AUTH_0") == os.Getenv("NBSR_HELD_GRAPHICAL_AUTH_1") {
		t.Fatal("independent virtual displays required")
	}
	for _, target := range []int{0, 1} {
		t.Run([]string{"first", "second"}[target], func(t *testing.T) { runHeldApplicationProcess(t, target, "view") })
	}
}

func runHeldApplicationProcess(t *testing.T, target int, uiMode string) {
	publicUI := uiMode != ""
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	root := idempotencyTestRoot(t)
	dir := func(name string) string {
		p := filepath.Join(root, name)
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
		return p
	}
	pin := func(prefix string) commissionedPinnedWorker {
		d, e := hex.DecodeString(os.Getenv(prefix + "_BINARY_SHA256"))
		if e != nil || len(d) != 32 {
			t.Fatal("missing exact role pin")
		}
		return commissionedPinnedWorker{Path: os.Getenv(prefix + "_BINARY_TEST"), SHA256: [32]byte(d)}
	}
	sourceRoot, gatewayRoot, holderRoot, independentRoot := dir("source"), dir("gateway"), dir("holder"), dir("independent")
	cfg := commissionedPairProvision{Source: pin("NBSR_COMMISSIONED_SOURCE"), Gateway: pin("NBSR_COMMISSIONED_GATEWAY"), SourceRoot: sourceRoot, GatewayRoot: gatewayRoot, Role: "admin", Independent: &commissionedPairIndependent{Worker: pin("NBSR_RETENTION_INDEPENDENT"), Root: independentRoot, HolderRoot: holderRoot}}
	base, pins, e := startCommissionedExternalPair(ctx, os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST"), os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_SHA256"), cfg)
	if e != nil {
		t.Fatal("exact external pair provision", e)
	}
	pair := newExternalLivePair(t, base, nil)
	pair.independent = true
	pair.held = true
	defer pair.Abort()
	now := uint64(time.Now().Unix())
	boot := commissionedSourceBootstrap{Gateway: pins.Gateway.Receipt, GatewayDir: filepath.Join(gatewayRoot, "authority-v3"), SourcePins: pins.Source, RouteKID: []byte("nbsr-roadmap-test-route")}
	var clients [2]*heldClientTestProcess
	var uis [2]heldApplicationTestUI
	var owners [2][32]byte
	for i := range clients {
		clients[i] = startHeldClientTestProcess(t, ctx, dir([]string{"client-a", "client-b"}[i]), heldClientProvision{SourceOperator: "source.operator", Profile: "nbsr-federation-dev-v1"}, true)
		req := validACPRequest(clients[i].public.Key)
		req.Device.ID = sha256.Sum256(clients[i].public.Public[:])
		req.Device.CredentialGeneration = req.Device.SigningKey.Generation
		req.Device.CredentialNotBefore, req.Device.CredentialExpiresAt = now-60, now+600
		req.Key.DeviceID, req.Key.DeviceGeneration = req.Device.ID, req.Device.CredentialGeneration
		req.Key.ServiceDigest = sha256.Sum256([]byte("service.internal"))
		req.Intent.TargetEdges = []string{"edge-b"}
		req.Key.TargetEdgeSetDigest = targetEdgeSetDigest(req.Intent.TargetEdges)
		req.Intent.ExpiresAt, req.DeadlineUnix = now+300, now+30
		req.Workload.CredentialExpiresAt, req.Workload.PolicyExpiresAt = now+600, now+600
		owners[i] = req.Device.ID
		boot.Devices = append(boot.Devices, req.Device)
		boot.Public = append(boot.Public, clients[i].public.Public)
		if i == 0 {
			boot.Route = cloneACPRequest(req)
			boot.Route.Device = identity.DeviceIdentity{}
			boot.Route.Key.DeviceID, boot.Route.Key.DeviceGeneration = [32]byte{}, 0
		}
	}
	if owners[0] == owners[1] || clients[0].public.Proof == clients[1].public.Proof {
		t.Fatal("client identity not independent")
	}
	pair.heldClients = clients[:]
	pair.heldTest = t
	ready, e := pair.StartSource(boot)
	if e != nil {
		t.Fatal("held enrollment", e)
	}
	for _, c := range clients {
		c.call(t, "bind", heldClientActiveConfig{Endpoint: ready.Endpoint, TLS: ready.TLS, ResultKey: ready.ResultKey, Issuer: ready.Issuer}, "enrolled_no_access")
		c.call(t, "check", struct{}{}, "policy_denied")
	}
	var pidfds []commissionedFaultChild
	defer func() {
		for _, c := range pidfds {
			unix.Close(c.fd)
		}
	}()
	h := commissionedPairProcessHooks(pair)
	mutate := func(op string, index int, ttl uint64, want string) error {
		st, e := pair.Admin(commissionedAdminCommand{Op: "status"})
		if e != nil || st.Op != "status" {
			return ErrBindingMismatch
		}
		r, e := pair.Admin(commissionedAdminCommand{Op: op, Owner: owners[index], Service: boot.Route.Intent.ServiceIdentity, ExpectedRevision: st.Revision, TTLSeconds: ttl})
		if e != nil || r.Op != want {
			return ErrBindingMismatch
		}
		return nil
	}
	proof := wirepeer.HeldApplicationProcessHooks{
		Report: func(v wirepeer.HeldApplicationEvidence) {
			b, e := json.Marshal(v)
			if e != nil {
				t.Fatal(e)
			}
			t.Logf("HELD_APP_EVIDENCE %s", b)
		},
		Launch: h.Launch, Head: h.Head, Terminal: h.Terminal,
		VerifyLive: func() error {
			if len(pidfds) == 0 {
				pidfds, e = pair.faultChildren(true)
				if e != nil || len(pidfds) != 3 {
					return ErrBindingMismatch
				}
			}
			for _, c := range pidfds {
				if n, e := unix.Poll([]unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}, 0); n != 0 || e != nil {
					return ErrBindingMismatch
				}
			}
			for _, c := range clients {
				select {
				case <-c.child.done:
					return ErrBindingMismatch
				default:
				}
			}
			return nil
		},
		Grant:       func(i int) error { return mutate("grant", i, 180, "grant_applied") },
		Revoke:      func(i int) error { return mutate("revoke", i, 0, "revocation_pending") },
		CheckDenied: func(i int) error { clients[i].call(t, "check", struct{}{}, "policy_denied"); return nil },
		Open: func(i int, c wirepeer.HeldLabApplicationConfig, id string) (wirepeer.HeldLabStreamIdentity, error) {
			if !publicUI {
				return clients[i].openApplication(t, pair, owners[i], c, id)
			}
			if uiMode == "view" {
				uis[i] = startHeldGraphicalTestUI(t, ctx, os.Getenv("NBSR_HELD_PUBLIC_PYTHON_DIR"), i)
			} else {
				uis[i] = startHeldPublicTestUI(t, ctx, os.Getenv("NBSR_HELD_PUBLIC_PYTHON_DIR"))
			}
			r := uis[i].invoke(t, "open", func() (heldClientReply, uint64, error) {
				ids, e := clients[i].openApplication(t, pair, owners[i], c, id)
				return heldClientReply{Seq: clients[i].seq, State: "application_open", Stream: &ids}, clients[i].seq, e
			})
			return *r.Stream, nil
		},
		Read: func(i int, want string) (wirepeer.HeldLabStreamIdentity, error) {
			state := "application_data"
			if want == "remote_reset" {
				state = "application_revoked"
			}
			var r heldClientReply
			if publicUI {
				r = uis[i].invoke(t, "read", func() (heldClientReply, uint64, error) {
					v := clients[i].call(t, "app_read", struct{}{}, state)
					return v, clients[i].seq, nil
				})
			} else {
				r = clients[i].call(t, "app_read", struct{}{}, state)
			}
			if r.Stream == nil || r.Marker != want {
				return wirepeer.HeldLabStreamIdentity{}, ErrBindingMismatch
			}
			return *r.Stream, nil
		},
		Denied: func(i int) error { clients[i].call(t, "app_deny", struct{}{}, "application_denied"); return nil },
		FreshDenied: func(i int) error {
			clients[i].call(t, "app_fresh_deny", struct{}{}, "application_tls_denied")
			return nil
		},
		Additional: func(i int, id string) (wirepeer.HeldLabStreamIdentity, error) {
			var r heldClientReply
			if publicUI {
				r = uis[i].invoke(t, "additional", func() (heldClientReply, uint64, error) {
					v := clients[i].call(t, "app_additional", struct{ Trace string }{id}, "application_additional")
					return v, clients[i].seq, nil
				})
			} else {
				r = clients[i].call(t, "app_additional", struct{ Trace string }{id}, "application_additional")
			}
			if r.Stream == nil {
				return wirepeer.HeldLabStreamIdentity{}, ErrBindingMismatch
			}
			return *r.Stream, nil
		},
	}
	if e = wirepeer.RoadmapHeldApplicationProcessLab(ctx, ready.SourceConfig, [32]byte(boot.Route.Key.PolicyHash), pins.Gateway.Receipt, ready.Issuer, owners, target, proof); e != nil {
		t.Fatal("real held application proof", e)
	}
	st, e := pair.Admin(commissionedAdminCommand{Op: "status"})
	if e != nil || len(st.Rows) != 2 {
		t.Fatal("source status", e)
	}
	for _, row := range st.Rows {
		if row.Owner == owners[target] && row.Phase != desktopPolicyRevoked || row.Owner == owners[1-target] && row.Phase != desktopPolicyIssued {
			t.Fatal("final selective source state")
		}
	}
	for i, c := range clients {
		if publicUI {
			uis[i].invoke(t, "quit", func() (heldClientReply, uint64, error) {
				v := c.call(t, "quit", struct{}{}, "disconnected")
				return v, c.seq, nil
			})
			c.child.in.Close()
			if e := c.child.wait(ctx); e != nil {
				t.Fatal("worker cleanup", e)
			}
		} else {
			c.close(t)
		}
	}
	if e = pair.Close(); e != nil {
		t.Fatal("role cleanup", e)
	}
	for _, c := range pidfds {
		if n, e := unix.Poll([]unix.PollFd{{Fd: int32(c.fd), Events: unix.POLLIN}}, 1000); n != 1 || e != nil {
			t.Fatal("role did not exit")
		}
	}
	t.Log("two exact client processes, gateway and source continuity, explicit selected reset and denial, original sibling bytes, independent origin receipts and cleanup verified")
}
