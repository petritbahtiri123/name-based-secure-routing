//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
)

func TestCommissionedColdSourceRecovery(t *testing.T) {
	if os.Getenv("NBSR_COMMISSIONED_PAIR_BINARY_TEST") == "" || os.Getenv("NBSR_RETENTION_INDEPENDENT_BINARY_TEST") == "" {
		t.Skip("exact protected live roles required")
	}
	runCommissionedGatewaySourceProcess(t, 0, "", true, true, true, true)
}
func coldRecoveryProof(t *testing.T, ctx context.Context, sourceRoot, independentRoot string, cfg commissionedSourceBootstrap, h *retentionPairHolder, pin [32]byte, signers []identity.Signer, reqs []AcquireRequest, prior []RenewRequest) {
	t.Helper()
	statePath, floorPath := filepath.Join(sourceRoot, "state", "desktop-policy.json"), filepath.Join(sourceRoot, "floor", "desktop-policy-floor.json")
	oldState, e := os.ReadFile(statePath)
	if e != nil {
		t.Fatal(e)
	}
	oldFloor, e := os.ReadFile(floorPath)
	if e != nil {
		t.Fatal(e)
	}
	worker := func(path, sha string) commissionedPinnedWorker {
		d, e := hex.DecodeString(os.Getenv(sha))
		if e != nil || len(d) != 32 {
			t.Fatal("role pin")
		}
		return commissionedPinnedWorker{Path: os.Getenv(path), SHA256: [32]byte(d)}
	}
	source := worker("NBSR_COMMISSIONED_SOURCE_BINARY_TEST", "NBSR_COMMISSIONED_SOURCE_BINARY_SHA256")
	independent := worker("NBSR_RETENTION_INDEPENDENT_BINARY_TEST", "NBSR_RETENTION_INDEPENDENT_BINARY_SHA256")
	run := func(expected [32]byte, accept bool) (newPin [32]byte) {
		controller, e := startRetentionIndependentClientHeld(ctx, independent, independentRoot, h.config, h, expected)
		if e != nil {
			t.Fatal(e)
		}
		defer controller.abort()
		previous := controller.snapshot()
		pr, pw, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		sr, sw, e := os.Pipe()
		if e != nil {
			commissionedCloseFiles(pr, pw)
			t.Fatal(e)
		}
		defer commissionedCloseFiles(pr, pw, sr, sw)
		done := make(chan error, 1)
		pipeCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() { done <- serveCommissionedRetentionSource(pipeCtx, controller, pr, sw) }()
		child, e := startCommissionedRoleChild(ctx, source, "source", sourceRoot, "recover-independent", []*os.File{sr, pw}, "")
		if e != nil {
			t.Fatal(e)
		}
		sr.Close()
		pw.Close()
		defer func() {
			commissionedCloseFiles(child.in, child.out)
			if child.cmd.Process != nil {
				_ = child.cmd.Process.Kill()
			}
			<-child.done
		}()
		boot := commissionedRecoveryBootstrap{Source: cfg, Anchor: previous.Record, AnchorPin: previous.Anchor}
		if e = child.send(ctx, boot, commissionedSourceBootstrapMax); e != nil {
			t.Fatal(e)
		}
		var ready commissionedRecoveryReady
		e = child.recv(ctx, &ready, commissionedSourceBootstrapMax, 25*time.Second)
		if !accept {
			if e == nil {
				t.Fatal("stale source returned ready")
			}
			select {
			case <-child.done:
				if child.err == nil {
					t.Fatal("stale source accepted")
				}
			case <-ctx.Done():
				t.Fatal("stale source did not terminate", ctx.Err())
			}
			a, _ := os.ReadFile(statePath)
			b, _ := os.ReadFile(floorPath)
			if !bytes.Equal(a, oldState) || !bytes.Equal(b, oldFloor) {
				t.Fatal("stale storage modified before external verification")
			}
			return expected
		}
		if e != nil || ready.Source.Op != "recovery_ready" || ready.Source.Revision != previous.Record.Body.SourceRevision+1 || ready.Source.ResultKey != cfg.SourcePins[4] || ready.Source.Issuer != cfg.SourcePins[1] || !commissionedReadyCertificate(ready.Source.TLS, cfg.SourcePins[6], "localhost") || len(ready.Rows) != len(signers) {
			t.Fatal("cold recovery ready", e)
		}
		for _, row := range ready.Rows {
			if row.Owner == cfg.Devices[0].ID && row.Phase != desktopPolicyRevoked || row.Owner == cfg.Devices[1].ID && row.Phase != desktopPolicyRevoking || row.Owner != cfg.Devices[0].ID && row.Owner != cfg.Devices[1].ID {
				t.Fatal("terminal target or issued sibling not correctly quarantined")
			}
		}
		roots := x509.NewCertPool()
		cert, e := x509.ParseCertificate(ready.Source.TLS)
		if e != nil {
			t.Fatal(e)
		}
		roots.AddCert(cert)
		purpose, e := ACPResultSigningPurpose()
		if e != nil {
			t.Fatal(e)
		}
		clock := func() uint64 { return uint64(time.Now().Unix()) }
		now := clock()
		issuers, e := NewStaticIssuerResolver([]IssuerRecord{{KID: ready.Source.ResultKID, PublicKey: ready.Source.ResultKey, Purpose: purpose, Profile: cfg.Route.Key.Profile, SourceOperator: cfg.Route.Key.SourceOperator, Generation: 1, NotBefore: now - 1, ExpiresAt: now + 600}})
		if e != nil {
			t.Fatal(e)
		}
		for i, signer := range signers {
			p, e := NewHTTPProvider(HTTPProviderConfig{Endpoint: ready.Source.Endpoint, TLSConfig: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, SourceOperator: cfg.Route.Key.SourceOperator, Profile: cfg.Route.Key.Profile, Signer: signer, ResultIssuers: issuers, RequestIDs: &runtimeRequestIDs{}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock})
			if e != nil {
				t.Fatal(e)
			}
			r := cloneACPRequest(reqs[i])
			r.DeadlineUnix = clock() + 20
			r.Intent.ExpiresAt = clock() + 30
			if _, e = rand.Read(r.RequestID[:]); e != nil {
				t.Fatal(e)
			}
			if _, e = p.Acquire(ctx, r); !errors.Is(e, ErrPolicyDenied) {
				p.Close()
				t.Fatal("fresh recovery acquire not explicit denial", e)
			}
			if prior[i].PreviousGrant != (RouteGrantDigest{}) {
				renew := prior[i]
				renew.AcquireRequest = r
				if _, e = rand.Read(renew.RequestID[:]); e != nil {
					t.Fatal(e)
				}
				if _, e = p.Renew(ctx, renew); !errors.Is(e, ErrPolicyDenied) {
					p.Close()
					t.Fatal("old grant reuse not denied", e)
				}
			}
			p.Close()
		}
		if e = child.send(ctx, struct{ Op string }{"close"}, commissionedAdminMaxLine); e != nil {
			t.Fatal(e)
		}
		child.in.Close()
		if e = child.wait(ctx); e != nil {
			t.Fatal("recovery cleanup", e)
		}
		select {
		case e = <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		newPin = controller.holderPin
		if e = controller.close(ctx); e != nil {
			t.Fatal(e)
		}
		current, e := h.load(ctx, newPin)
		if e != nil || current.Record.Body.SourceRevision < ready.Source.Revision {
			t.Fatal("recovery holder latest", e)
		}
		return
	}
	newest := run(pin, true)
	// Simulate restoring only the source rollback domain. Independent holder/worker remain newest.
	if e = os.WriteFile(statePath, oldState, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(floorPath, oldFloor, 0600); e != nil {
		t.Fatal(e)
	}
	run(newest, false)
	t.Log("actual cold source protected identity; signed denial of both fresh and old authorization; restored source refused without mutation")
}
