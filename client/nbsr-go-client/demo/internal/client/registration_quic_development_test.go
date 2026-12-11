//go:build connector_development

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"nbsr.local/client/nbsr-go-client/internal/session"
	"nbsr.local/client/nbsr-go-client/streamclient"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The worker advances this clock serially at authenticated fixture observations.
type stage4Clock struct {
	now  uint64
	at   uint64
	fire func()
}

func (c *stage4Clock) AfterUnixFunc(at uint64, fire func()) func() {
	if c.fire != nil {
		panic("overlapping registration timers")
	}
	c.at, c.fire = at, fire
	return func() { c.fire = nil }
}

func (c *stage4Clock) advance(now uint64) {
	c.now = now
	if c.fire != nil && c.at <= now {
		fire := c.fire
		c.fire = nil
		fire()
	}
}

func (c *stage4Clock) NowUnix() uint64 { return c.now }

// Real QUIC application bytes with separately supplied application-authority
// fixtures. Registration provenance still arrives over private local harness IPC.
func TestDevelopmentRegistrationNativeProcess(t *testing.T) {
	if os.Getenv("NBSR_STAGE4_WORK_FIXTURE") != "1" {
		t.Skip("opt-in native QUIC worker")
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 65536))
	decoder.DisallowUnknownFields()
	root, err := os.MkdirTemp("", "nbsr-stage4-quic-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error("fixture PKI cleanup failed")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	clock := &stage4Clock{}
	var peer *wirepeer.Client
	var owner *streamclient.DevelopmentOwnedChannel
	var opens int
	var readStarted chan struct{}
	for attempt := uint64(1); attempt <= 2; attempt++ {
		var input struct {
			Now          uint64
			Registration session.DevelopmentRegistrationFixture
			Mapping      session.DevelopmentServiceNameFixture
			Quic         struct {
				Endpoint      string
				CA, Cert, Key []byte
			}
		}
		if decoder.Decode(&input) != nil || input.Registration.Generation != attempt || input.Registration.Expires != input.Now+1 {
			t.Fatal("invalid private observation")
		}
		clock.advance(input.Now)
		for name, data := range map[string][]byte{"ca": input.Quic.CA, "cert": input.Quic.Cert, "key": input.Quic.Key} {
			if err := os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
				t.Fatal("fixture PKI write")
			}
		}
		peer, err = wirepeer.Dial(ctx, wirepeer.Readiness{ALPN: wirepeer.ALPN, QUICVersion: wirepeer.QUICVersion, TLSVersion: wirepeer.TLSVersion, Endpoint: input.Quic.Endpoint, ServerName: "connector-gateway.test", CADER: filepath.Join(root, "ca"), ClientCertDER: filepath.Join(root, "cert"), ClientKeyDER: filepath.Join(root, "key")})
		if err != nil {
			t.Fatal("QUIC fixture dial failed")
		}
		defer peer.Close()
		if attempt == 1 {
			cfg := streamclient.OwnedChannelConfig{Now: input.Now, ExpiresAt: input.Now + 60, TSGeneration: 1, ChannelGeneration: 1, AuthorityGeneration: 1, ChannelID: [16]byte{41}, DeviceID: [32]byte{1}, PolicyDigest: [32]byte{2}, ServiceDigest: input.Mapping.Digest, RouteGrantDigest: [32]byte{3}, ProofThumbprint: [32]byte{4}, SourceOperator: "fixture-source", Gateway: "fixture-gateway", ServiceIdentity: "fixture-application", Profile: streamclient.ProfileID, Transport: "quic", Open: func(ctx context.Context) (streamclient.Wire, uint64, error) {
				opens++
				s, e := peer.OpenApplication(ctx)
				if e != nil {
					return nil, 0, e
				}
				return &observedReplyWire{s, &readStarted}, uint64(s.StreamID()), nil
			}}
			owner, err = streamclient.NewDevelopmentOwnedChannel(ctx, cfg, clock)
		} else {
			err = owner.Reopen()
		}
		if err != nil {
			t.Fatal(err)
		}
		before := opens
		if _, err := owner.Open(ctx); err == nil || opens != before {
			t.Fatal("unregistered reconnect opened wire")
		}
		permission := session.DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: input.Registration.Service, ServiceDigest: input.Mapping.Digest, Expires: input.Now + 30, RequestDeadline: input.Now + 40, CompletionGrace: 6}
		if err := owner.Bind(input.Registration, input.Mapping, permission); err != nil {
			t.Fatal(err)
		}
		stream, err := owner.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte("stage4-loopback-payload")
		if attempt == 2 {
			payload = []byte("stage4-stalled-response")
		}
		if _, err = stream.Write(payload); err != nil {
			t.Fatal(err)
		}
		// Keep response bytes outstanding across registration expiry on this stream.
		readReply := func(want []byte) {
			t.Helper()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(stream, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("QUIC reply at logical time %d: %v", clock.now, err)
			}
		}
		readReply(payload[:1])
		fmt.Printf("STAGE4_WORK_REGISTERED session=%d streams=1\n", attempt)
		var loss struct {
			Now     uint64
			Expired bool
		}
		if decoder.Decode(&loss) != nil || loss.Now != input.Now+boolUint(attempt == 1) || loss.Expired != (attempt == 1) {
			t.Fatal("invalid loss observation")
		}
		// Session one uses the gateway's expiry observation. On the fresh session
		// advance the application fixture clock independently through the grace bound.
		clock.advance(input.Registration.Expires)
		before = opens
		if _, err := owner.Open(ctx); !errors.Is(err, session.ErrDevelopmentRegistration) || opens != before {
			t.Fatalf("new work at expiry: %v, wire opens %d -> %d", err, before, opens)
		}
		if loss.Expired {
			readReply(payload[1:])
		} else {
			clock.advance(clock.now + 5)
			readReply(payload[1 : len(payload)-1])
			readStarted = make(chan struct{})
			readDone := make(chan error, 1)
			go func() {
				var tail [1]byte
				n, err := stream.Read(tail[:])
				if n != 0 {
					err = fmt.Errorf("received %d unexpected bytes", n)
				}
				readDone <- err
			}()
			select {
			case <-readStarted: // The read passed application admission before the deadline.
			case <-ctx.Done():
				t.Fatal("QUIC read never started")
			}
			clock.advance(clock.now + 1)
			select {
			case err := <-readDone:
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("pending QUIC read: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("QUIC read remained blocked after deadline")
			}
			var last [1]byte
			if n, err := stream.Read(last[:]); n != 0 || !errors.Is(err, session.ErrStreamClosed) {
				t.Fatalf("response at expiry + 6: got %d bytes, err %v", n, err)
			}
			if u := owner.Usage(); u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
				t.Fatal("deadline left owned work")
			}
		}
		if err := owner.Retire(); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write(payload); err == nil {
			t.Fatal("retired stream writable")
		}
		if err := peer.Close(); err != nil {
			t.Fatal("QUIC close")
		}
		if u := owner.Usage(); u.Channels != 0 || u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
			t.Fatal("ownership leak")
		}
		fmt.Printf("STAGE4_WORK_CLEANED session=%d streams=0 pending=0\n", attempt)
	}
	// Retire already released the last channel; the owner keeps no application work.
	if opens != 2 {
		t.Fatal("unexpected application opens")
	}
	if err := owner.Finish(); err != nil {
		t.Fatal(err)
	}
	if owner.Usage().Sessions != 0 {
		t.Fatal("session leak")
	}
	if err := os.RemoveAll(root); err != nil {
		t.Fatal("fixture PKI cleanup failed")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("fixture PKI remains")
	}
	fmt.Println("STAGE4_WORK_PASS sessions=2 application_wire=quic authority_handoff=private_fixture_ipc owned=0")
}

type observedReplyWire struct {
	wirepeer.ApplicationStream
	started *chan struct{}
}

func (w *observedReplyWire) Read(buf []byte) (int, error) {
	if ch := *w.started; ch != nil {
		close(ch)
	}
	return w.ApplicationStream.Read(buf)
}

func (w *observedReplyWire) SetReadDeadline(t time.Time) error {
	return w.ApplicationStream.(interface{ SetReadDeadline(time.Time) error }).SetReadDeadline(t)
}

func boolUint(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}
