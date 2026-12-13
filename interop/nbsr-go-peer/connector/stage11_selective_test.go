//go:build connector_development && stage6_quic && stage11_quic

package connector

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
)

// One native registration. STOP_SENDING on one stream cancels just its
// blocked origin reader. Retain both handles until their goroutines return.
func TestSelectiveConnector(t *testing.T) {
	if os.Getenv("NBSR_S11_LOCAL_SELECTIVE") != "isolated" {
		t.Skip("isolated registration fixture only")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var cfg struct {
		loopConfig
		Now uint64
	}
	if json.NewDecoder(io.LimitReader(os.Stdin, 131072)).Decode(&cfg) != nil || cfg.Case != "reconnect-after-expiry" {
		t.Fatal("registration fixture")
	}
	pin, err := stage3Endpoint(cfg.Endpoint, true)
	if err != nil || pin == "" || os.Getenv("NBSR_STAGE3_TWO_VM") != "1" {
		t.Fatal("registration endpoint")
	}
	t.Setenv("NBSR_CONNECTOR_DOCKER_ENDPOINT", pin)
	env, err := Decode(ALPN, cfg.Request)
	if err != nil || env.Body[13] != uint64(1) {
		t.Fatal("registration encoding")
	}
	peer, err := loopDial(cfg.loopConfig)
	if err != nil {
		t.Fatal("connector dial")
	}
	defer peer.Close()
	expected := sha256.Sum256(cfg.ServerKey)
	c, err := NewCoordinator(&fixtureClock{now: cfg.Now}, stage3GatewayFixture{expected, env.Body, cfg.Now}, expected, env.SessionID, env.Body)
	if err != nil || c.Connect(loopDialer{peer}) != nil || c.Owner() != nil || c.Begin(env.Body) != nil || c.Owner() == nil || !c.Owner().Eligible {
		t.Fatal("registration")
	}
	before := *c.Owner()
	fmt.Println("STAGE4_REGISTERED session=1")
	type outcome struct {
		id  quic.StreamID
		err error
	}
	done := make(chan outcome, 2)
	for i, label := range []string{"A", "B"} {
		s, err := peer.conn.AcceptStream(ctx)
		if err != nil || s.StreamID() != quic.StreamID(1+4*i) || c.Owner() == nil || !c.Owner().Eligible || c.Owner().Digest != before.Digest {
			t.Fatal("unexpected stream owner")
		}
		deadline, _ := ctx.Deadline()
		if s.SetDeadline(deadline) != nil {
			t.Fatal("deadline")
		}
		raw, err := io.ReadAll(io.LimitReader(s, 4097))
		if err != nil || string(raw) != "GET /"+label+" HTTP/1.1\r\nHost: service.example:8443\r\n\r\n" {
			t.Fatal("request scope")
		}
		var dial net.Dialer
		conn, err := dial.DialContext(ctx, "tcp", "10.203.18.3:9081")
		if err != nil {
			t.Fatal("private origin")
		}
		defer conn.Close()
		if conn.SetDeadline(deadline) != nil {
			t.Fatal("origin deadline")
		}
		if n, err := conn.Write(raw); err != nil || n != len(raw) {
			t.Fatal("origin request")
		}
		go func() {
			stop := context.AfterFunc(s.Context(), func() { conn.Close() })
			_, err := io.Copy(s, conn)
			stop()
			var reset *quic.StreamError
			if errors.As(context.Cause(s.Context()), &reset) && reset.Remote && reset.ErrorCode == 0x534c && errors.Is(err, net.ErrClosed) {
				s.CancelWrite(0x534c)
				fmt.Printf("SELECTIVE_STOP %d\n", s.StreamID())
				err = nil
			} else if err == nil {
				err = s.Close()
			}
			conn.Close()
			done <- outcome{s.StreamID(), err}
		}()
	}
	seen := map[quic.StreamID]bool{}
	for len(seen) < 2 {
		select {
		case result := <-done:
			if result.err != nil || seen[result.id] {
				t.Fatal("relay completion")
			}
			seen[result.id] = true
		case <-ctx.Done():
			t.Fatal("relay deadline")
		}
	}
	if c.Owner() == nil || !c.Owner().Eligible || c.Owner().Digest != before.Digest {
		t.Fatal("registration changed")
	}
	fmt.Println("SELECTIVE_CONNECTOR_DONE")
	select {
	case <-peer.conn.Context().Done():
	case <-ctx.Done():
		t.Fatal("cleanup timeout")
	}
	if c.Close() != nil || c.Owner() != nil || !peer.closed {
		t.Fatal("connector cleanup")
	}
	fmt.Println("STAGE4_CLEANED session=1 owner_count=0 socket_released=true")
	fmt.Println("SELECTIVE_CONNECTOR_CLEAN")
}
