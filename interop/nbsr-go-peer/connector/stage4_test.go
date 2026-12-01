//go:build connector_development

package connector

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

// Private supervisor IPC coordinates logical time and cleanup. It is not authority.
func runStage4Reconnect(t *testing.T, decoder *json.Decoder, cfg loopConfig, now uint64) {
	t.Helper()
	if os.Getenv("NBSR_STAGE3_TWO_VM") != "" || os.Getenv("NBSR_CONNECTOR_DOCKER_ENDPOINT") != "" {
		t.Fatal("Stage 4 is local loopback only")
	}
	var previous [16]byte
	var previousExporter [32]byte
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := stage3Endpoint(cfg.Endpoint, false); err != nil {
			t.Fatal("local endpoint required")
		}
		env, err := Decode(ALPN, cfg.Request)
		if err != nil || cfg.Case != "reconnect-after-expiry" || env.Body[13] != uint64(1) {
			t.Fatal("explicit short-lease fixture required")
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
