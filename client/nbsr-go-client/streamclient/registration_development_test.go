//go:build connector_development

package streamclient

import (
	"context"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
	"nbsr.local/client/nbsr-go-client/internal/session"
	"testing"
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
