//go:build connector_development

package streamclient

import (
	"context"
	"errors"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
	"nbsr.local/client/nbsr-go-client/internal/session"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"
)

type developmentClock struct{ now uint64 }

func (c *developmentClock) NowUnix() uint64 { return c.now }
func TestDevelopmentOwnedChannelExpiryRetainsManagerAndCleans(t *testing.T) {
	wire := newMappedWire()
	cfg := mappedConfig(wire)
	clock := &developmentClock{cfg.Now}
	name, _ := resolution.CanonicalizePresentationName("svc.example")
	cfg.ServiceDigest = resolution.DigestCanonicalName(name)
	owner, err := NewDevelopmentOwnedChannel(context.Background(), cfg, clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Open(context.Background()); err == nil {
		t.Fatal("unregistered channel admitted work")
	}
	reg := session.DevelopmentRegistrationFixture{Session: [16]byte{1}, Generation: 1, Service: [32]byte{2}, Expires: clock.now + 1, Eligible: true}
	mapping := session.DevelopmentServiceNameFixture{Name: name.String(), Service: reg.Service, Digest: cfg.ServiceDigest}
	permission := session.DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: reg.Service, ServiceDigest: cfg.ServiceDigest, Expires: cfg.ExpiresAt, RequestDeadline: cfg.ExpiresAt, CompletionGrace: 1}
	if err := owner.Bind(reg, mapping, permission); err != nil {
		t.Fatal(err)
	}
	if err := owner.Reopen(); err == nil || owner.Work == nil {
		t.Fatal("replacement before cleanup")
	}
	stream, err := owner.Open(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	clock.now++
	if err := owner.Work.Poll(); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Open(context.Background()); err == nil {
		t.Fatal("expired admission")
	}
	if stream.State() != session.ApplicationStreamAccepted {
		t.Fatal("independent work killed")
	}
	if err := owner.Retire(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Reopen(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Bind(reg, mapping, permission); err == nil {
		t.Fatal("stale owner reused after reconnect")
	}
	reg.Generation++
	reg.Session[0]++
	reg.Expires = clock.now + 2
	if err := owner.Bind(reg, mapping, permission); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if u := owner.Usage(); u.Sessions != 0 || u.Channels != 0 || u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
		t.Fatal(u)
	}
}

// The admission ACK comes from mappedWire. Subsequent reads use an open pipe
// with no response bytes. Like QUIC, Close on the send half cannot wake Read.
type stalledReplyWire struct {
	*mappedWire
	reader net.Conn
}

func (w *stalledReplyWire) Read(b []byte) (int, error) {
	if w.read.Len() != 0 {
		return w.mappedWire.Read(b)
	}
	return w.reader.Read(b)
}
func (w *stalledReplyWire) SetReadDeadline(deadline time.Time) error {
	return w.reader.SetReadDeadline(deadline)
}

func TestBlockedResponseAtRegistrationGraceDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reader, peer := net.Pipe()
		defer reader.Close()
		defer peer.Close()
		cfg := mappedConfig(&stalledReplyWire{newMappedWire(), reader})
		clock := DevelopmentTimerClock{}
		cfg.Now = clock.NowUnix()
		cfg.ExpiresAt = cfg.Now + 100
		name, _ := resolution.CanonicalizePresentationName("svc.example")
		cfg.ServiceDigest = resolution.DigestCanonicalName(name)
		owner, err := NewDevelopmentOwnedChannel(t.Context(), cfg, clock)
		if err != nil {
			t.Fatal(err)
		}
		reg := session.DevelopmentRegistrationFixture{Session: [16]byte{1}, Generation: 1, Service: [32]byte{2}, Expires: cfg.Now + 1, Eligible: true}
		mapping := session.DevelopmentServiceNameFixture{Name: name.String(), Service: reg.Service, Digest: cfg.ServiceDigest}
		permission := session.DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: reg.Service, ServiceDigest: cfg.ServiceDigest, Expires: cfg.ExpiresAt, RequestDeadline: cfg.ExpiresAt, CompletionGrace: 6}
		if err := owner.Bind(reg, mapping, permission); err != nil {
			t.Fatal(err)
		}
		stream, err := owner.Open(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			var response [1]byte
			n, err := stream.Read(response[:])
			if n != 0 {
				t.Errorf("unexpected response bytes: %d", n)
			}
			done <- err
		}()
		deadline := time.Unix(int64(reg.Expires+6), 0)
		for _, at := range []time.Time{time.Now(), time.Unix(int64(reg.Expires), 0), deadline.Add(-time.Nanosecond), deadline} {
			time.Sleep(time.Until(at)) // synctest advances virtual time only.
			synctest.Wait()            // Read has returned or is durably blocked, without a sleep.
			select {
			case err := <-done:
				if !at.Equal(deadline) || !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("read at %v: %v", at, err)
				}
			default:
				if at.Equal(deadline) {
					t.Fatal("read still blocked at deadline")
				}
			}
		}
		if u := owner.Usage(); u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
			t.Fatal(u)
		}
		if err := owner.Close(); err != nil {
			t.Fatal(err)
		}
	})
}
