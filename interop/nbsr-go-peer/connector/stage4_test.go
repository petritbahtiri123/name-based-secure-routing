//go:build connector_development

package connector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

// Private supervisor IPC coordinates logical time and cleanup. It is not authority.
func runStage4Reconnect(t *testing.T, decoder *json.Decoder, cfg loopConfig, now uint64) {
	t.Helper()
	remote, scopeErr := stage4SplitScope(cfg.Endpoint)
	if scopeErr != nil {
		t.Fatal("explicit Stage 4 split profile required")
	}
	var previous [16]byte
	var previousExporter [32]byte
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := stage3Endpoint(cfg.Endpoint, remote); err != nil {
			t.Fatal("local endpoint required")
		}
		env, err := Decode(ALPN, cfg.Request)
		if err != nil || cfg.Case != "reconnect-after-expiry" || env.Body[13] != uint64(1) {
			t.Fatal("explicit short-lease fixture required")
		}
		if remote {
			pin := os.Getenv("NBSR_CONNECTOR_DOCKER_ENDPOINT")
			if pin != "" && pin != cfg.Endpoint {
				t.Fatal("changed registration endpoint")
			}
			if os.Setenv("NBSR_CONNECTOR_DOCKER_ENDPOINT", cfg.Endpoint) != nil {
				t.Fatal("endpoint pin")
			}
		}
		p, err := loopDial(cfg)
		if err != nil {
			t.Fatal("dial failed")
		}
		defer p.Close()
		exported, err := p.Export(ExporterLabel, []byte("named-stage4-session-separation-fixture"))
		if err != nil || (attempt == 2 && exported == previousExporter) {
			t.Fatal("TLS exporter reused")
		}
		previousExporter = exported
		expected := sha256.Sum256(cfg.ServerKey)
		clock := &fixtureClock{now: now}
		c, err := NewCoordinator(clock, stage3GatewayFixture{expected, env.Body, now}, expected, env.SessionID, env.Body)
		if err != nil || c.Connect(loopDialer{p}) != nil || c.Owner() != nil {
			t.Fatal("handshake is not registration")
		}
		if c.Begin(env.Body) != nil || c.Owner() == nil || !c.Owner().Eligible {
			t.Fatal("fresh registration failed")
		}
		before := *c.Owner()
		if before.Expires != now+1 {
			t.Fatal("fixture lease")
		}
		fmt.Printf("STAGE4_REGISTERED session=%d\n", attempt)
		if os.Getenv("NBSR_STAGE5_CASE") != "" {
			if !stage5Scope(remote, os.Getenv("NBSR_STAGE5_PAIR"), os.Getenv("NBSR_STAGE4_SPLIT")) {
				t.Fatal("invalid relay profile")
			}
			serveOriginOnce(t, p, c)
		}
		select {
		case <-p.conn.Context().Done():
		case <-time.After(5 * time.Second):
			t.Fatal("gateway loss not observed")
		}
		if attempt == 1 {
			clock.now = before.Expires
			if c.Owner().Eligible {
				t.Fatal("expired owner remained eligible")
			}
			env.Body[1], env.Body[14], env.Body[15] = "renew", clock.now, before.Digest[:]
			if c.Begin(env.Body) == nil {
				t.Fatal("expired renewal accepted")
			}
			fmt.Println("STAGE4_EXPIRED old_registration_rejected=true")
		}
		if c.Close() != nil || c.Owner() != nil || !p.closed {
			t.Fatal("unconfirmed local cleanup")
		}
		fmt.Printf("STAGE4_CLEANED session=%d owner_count=0 socket_released=true\n", attempt)
		previous = env.SessionID
		if attempt == 1 {
			var next struct {
				loopConfig
				Now                    uint64
				PreviousCleanupSession []byte
			}
			if decoder.Decode(&next) != nil {
				t.Fatal("next fixture missing")
			}
			envelope, err := Decode(ALPN, next.Request)
			if err != nil || next.Now != now+1 || !reconnectAllowed(previous, envelope.SessionID, next.PreviousCleanupSession, true) {
				t.Fatal("fresh session cleanup gate")
			}
			cfg, now = next.loopConfig, next.Now
		}
	}
	fmt.Println("STAGE4_CONNECTOR_PASS sessions=2 owner_count=0 socket_released=true")
}

func stage4SplitScope(endpoint string) (bool, error) {
	mode := os.Getenv("NBSR_STAGE4_SPLIT")
	if mode != "" && mode != "local" && mode != "vm" {
		return false, ErrInvalid
	}
	remote := mode == "vm"
	if (remote && os.Getenv("NBSR_STAGE3_TWO_VM") != "1") || (!remote && (os.Getenv("NBSR_STAGE3_TWO_VM") != "" || os.Getenv("NBSR_CONNECTOR_DOCKER_ENDPOINT") != "")) {
		return false, ErrInvalid
	}
	if _, err := stage3Endpoint(endpoint, remote); err != nil {
		return false, err
	}
	if pin := os.Getenv("NBSR_CONNECTOR_DOCKER_ENDPOINT"); pin != "" && pin != endpoint {
		return false, ErrInvalid
	}
	return remote, nil
}

func TestStage4SplitScope(t *testing.T) {
	for _, row := range []struct {
		mode, vm, endpoint, pin string
		want                    bool
	}{
		{"local", "", "127.0.0.1:12345", "", true},
		{"vm", "1", "10.77.0.1:12345", "", true},
		{"vm", "", "10.77.0.1:12345", "", false},
		{"local", "1", "10.77.0.1:12345", "", false},
		{"vm", "1", "127.0.0.1:12345", "", false},
		{"vm", "1", "10.77.0.2:12345", "", false},
		{"vm", "1", "10.77.0.1:12345", "10.77.0.1:12346", false},
		{"unknown", "", "127.0.0.1:12345", "", false},
	} {
		t.Setenv("NBSR_STAGE4_SPLIT", row.mode)
		t.Setenv("NBSR_STAGE3_TWO_VM", row.vm)
		t.Setenv("NBSR_CONNECTOR_DOCKER_ENDPOINT", row.pin)
		_, err := stage4SplitScope(row.endpoint)
		if (err == nil) != row.want {
			t.Fatalf("scope %q %q: %v", row.mode, row.endpoint, err)
		}
	}
}

func stage5Scope(remote bool, pair, split string) bool {
	return remote && pair == "vm" && split == "vm" ||
		!remote && (pair == "local" && split == "local" || pair == "" && split == "")
}

func TestStage5Scope(t *testing.T) {
	for _, remote := range []bool{true, false} {
		for _, pair := range []string{"", "local", "vm", "unknown"} {
			for _, split := range []string{"", "local", "vm", "unknown"} {
				want := pair == split && (remote && pair == "vm" || !remote && (pair == "" || pair == "local"))
				if stage5Scope(remote, pair, split) != want {
					t.Fatal("unexpected relay scope", remote, pair, split)
				}
			}
		}
	}
}

// A single server-initiated stream on this exact outbound fixture connection.
// FIN delimits one bounded request. No retry or target is supplied by the peer.
// quic-go can wake AcceptStream before it cancels the connection context.
// The caller still waits for Done before expiry, cleanup or another session.
func originPeerClosed(conn context.Context, err error) bool {
	var closed *quic.ApplicationError
	if errors.As(err, &closed) {
		return closed.Remote && closed.ErrorCode == 0
	}
	return conn.Err() != nil && errors.Is(err, context.Canceled)
}

func TestOriginPeerClosedBeforeContextCancellation(t *testing.T) {
	ctx := context.Background()
	if !originPeerClosed(ctx, &quic.ApplicationError{Remote: true}) {
		t.Fatal("normal peer close misreported as dispatch timeout")
	}
	for _, err := range []error{context.DeadlineExceeded, &quic.ApplicationError{}, &quic.ApplicationError{Remote: true, ErrorCode: 1}} {
		if originPeerClosed(ctx, err) {
			t.Fatal("unexpected stream failure accepted before shutdown")
		}
	}
}

func serveOriginOnce(t *testing.T, p *loopPeer, c *Coordinator) {
	t.Helper()
	ctx, cancel := context.WithTimeout(p.conn.Context(), 5*time.Second)
	defer cancel()
	stream, err := p.conn.AcceptStream(ctx)
	if err != nil {
		if originPeerClosed(p.conn.Context(), err) {
			return
		}
		t.Fatal("origin dispatch timeout")
	}
	if stream.StreamID() != 1 || stream.SetDeadline(time.Now().Add(4*time.Second)) != nil {
		t.Fatal("origin stream")
	}
	defer stream.CancelRead(0)
	raw, err := io.ReadAll(io.LimitReader(stream, 4097))
	owner := c.Owner()
	if err != nil || len(raw) == 0 || len(raw) > 4096 || owner == nil || !owner.Eligible {
		t.Fatal("invalid relay dispatch")
	}
	// Match the independently authorized presentation name even if the
	// adapter was accidentally configured for some other virtual host.
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal("invalid fixture request")
	}
	request.Body.Close()
	expectedHost := "service.example:8080"
	if mode, ok := os.LookupEnv("NBSR_STAGE6_PAIR"); ok {
		if (mode != "local" && mode != "vm") || os.Getenv("NBSR_STAGE5_CASE") != "allow" || mode != os.Getenv("NBSR_STAGE4_SPLIT") || mode != os.Getenv("NBSR_STAGE5_PAIR") {
			t.Fatal("invalid Stage 6 pair profile")
		}
		expectedHost = "service.example:8443"
	}
	if request.Host != expectedHost {
		if stream.Close() != nil {
			t.Fatal("relay rejection")
		}
		return
	}
	cmd := exec.CommandContext(ctx, "./origin-connector")
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(raw)
	var response, receipt bytes.Buffer
	cmd.Stdout = &response
	cmd.Stderr = &receipt
	err = cmd.Run()
	if ctx.Err() != nil {
		if os.Getenv("NBSR_STAGE5_CASE") != "disconnect" || p.conn.Context().Err() == nil {
			t.Fatal("unconfirmed relay cancellation")
		}
		return
	}
	if err != nil {
		if receipt.String() != "NBSR_DEMO_BACKEND_COMPLETE requests=0 status=failed\n" || response.Len() != 0 {
			t.Fatal("unexpected adapter error")
		}
	} else {
		if receipt.String() != "NBSR_DEMO_BACKEND_COMPLETE requests=1 status=ok\n" || response.Len() == 0 || response.Len() > 4096 {
			t.Fatal("invalid adapter output")
		}
		if _, err := stream.Write(response.Bytes()); err != nil {
			t.Fatal("relay response")
		}
	}
	if stream.Close() != nil {
		t.Fatal("relay FIN")
	}
}
