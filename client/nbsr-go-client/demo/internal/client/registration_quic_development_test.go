//go:build connector_development

package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/quic-go/quic-go"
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
	var activeWire *observedReplyWire
	outage := os.Getenv("NBSR_STAGE4_TEMPORARY_OUTAGE_FIXTURE") == "1"
	saturation := os.Getenv("NBSR_STAGE4_SATURATION_FIXTURE") == "1"
	var extraOpened chan struct{}
	var previous session.DevelopmentRegistrationFixture
	sessions := 2
	for attempt := uint64(1); attempt <= uint64(sessions); attempt++ {
		var input struct {
			Now          uint64
			R2           bool
			Disconnect   bool
			Registration session.DevelopmentRegistrationFixture
			Mapping      session.DevelopmentServiceNameFixture
			Quic         struct {
				Endpoint      string
				CA, Cert, Key []byte
			}
		}
		if decoder.Decode(&input) != nil || input.Registration.Generation != attempt || input.Registration.Expires <= input.Now || (!input.R2 && !input.Disconnect && input.Registration.Expires != input.Now+1) {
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
				if extraOpened != nil {
					extraOpened <- struct{}{}
					return s, uint64(s.StreamID()), nil
				}
				activeWire = &observedReplyWire{ApplicationStream: s, started: &readStarted}
				return activeWire, uint64(s.StreamID()), nil
			}}
			create := streamclient.NewDevelopmentOwnedChannel
			if saturation {
				create = streamclient.NewDevelopmentSaturationChannel
			}
			owner, err = create(ctx, cfg, clock)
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
		if (saturation && (outage || input.R2 || input.Disconnect)) || (outage && input.Disconnect) {
			t.Fatal("incompatible Stage 4 fixture selection")
		}
		if outage && attempt == 2 {
			if err := owner.Work.WithdrawForSourceOutage(previous, input.Now-1); !errors.Is(err, session.ErrDevelopmentRegistration) {
				t.Fatal("stale outage accepted on fresh registration")
			}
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
		if saturation && attempt == 1 {
			extraOpened = make(chan struct{}, 64)
			checkSaturation(t, ctx, owner, stream, extraOpened, &opens)
			extraOpened = nil
		}
		if outage {
			// Named application-side source fixture, delivered while the lease is still valid.
			previous = input.Registration
			if err := owner.Work.WithdrawForSourceOutage(previous, input.Now); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.Open(ctx); !errors.Is(err, session.ErrDevelopmentRegistration) || opens != before+1 {
				t.Fatal("temporary outage admitted new work")
			}
		}
		fmt.Printf("STAGE4_WORK_REGISTERED session=%d streams=1\n", attempt)
		if input.Disconnect {
			sessions = 1
			if input.R2 || attempt != 1 || stream.StreamID() != 4 {
				t.Fatal("invalid disconnect scenario")
			}
			if n, err := stream.Write([]byte{1}); n != 1 || err != nil {
				t.Fatal("peer close trigger")
			}
			var tail [1]byte
			n, readErr := stream.Read(tail[:])
			var remote *quic.ApplicationError
			if n != 0 || !errors.As(readErr, &remote) || !remote.Remote || remote.ErrorCode != 0x5344 || remote.ErrorMessage != "stage4-link-loss" {
				t.Fatal("expected remote QUIC connection close on active stream")
			}
			if owner.Usage().ApplicationStreams != 1 || activeWire.closeCalls != 0 {
				t.Fatal("unexpected automatic stream close")
			}
			fmt.Println("PAIR_LOSS remote=true code=21316 stream=4 owned_before_cleanup=1")
		} else if input.R2 {
			if attempt != 1 {
				t.Fatal("unexpected R2 session")
			}
			sessions = 1
			var event struct {
				At           uint64
				Registration session.DevelopmentRegistrationFixture
				Effect       string
			}
			if decoder.Decode(&event) != nil || event.At != clock.now || event.Registration != input.Registration {
				t.Fatal("R2 fixture owner/time mismatch")
			}
			switch event.Effect {
			case "terminate-active-use":
				activeWire.failNextClose = true
				if err := owner.Work.Terminate(event.Registration); !errors.Is(err, session.ErrDevelopmentCleanup) {
					t.Fatalf("R2 close: %v", err)
				}
				var tail [1]byte
				if n, err := stream.Read(tail[:]); n != 0 || !errors.Is(err, session.ErrStreamClosed) {
					t.Fatalf("terminated response: %d, %v", n, err)
				}
			case "deny-new-use":
				if err := owner.Work.DenyNewUse(event.Registration, event.At); err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("unknown verified fixture effect")
			}
			before = opens
			if _, err := owner.Open(ctx); !errors.Is(err, session.ErrDevelopmentRegistration) || opens != before {
				t.Fatal("R2 allowed new work")
			}
			if event.Effect == "terminate-active-use" {
				checkExplicitCloseRetry(t, owner, stream, activeWire, clock)
				fmt.Println("STAGE4_R2_QUIC_TERMINATED retained=1 explicit_retry=1 streams=0")
			} else {
				if activeWire.closeCalls != 0 || stream.State() != session.ApplicationStreamAccepted {
					t.Fatal("denial closed active work")
				}
				readReply(payload[1:])
				fmt.Println("STAGE4_R2_QUIC_DENIED active_response_completed=true")
			}
		} else {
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
				deadline := input.Registration.Expires + permission.CompletionGrace
				if outage {
					deadline = input.Now + permission.CompletionGrace
				}
				clock.advance(deadline - 1)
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
				injectCloseFailure := os.Getenv("NBSR_STAGE4_CLOSE_RETRY_FIXTURE") == "1"
				activeWire.failNextClose = injectCloseFailure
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
					t.Fatalf("response at logical deadline %d: got %d bytes, err %v", clock.now, n, err)
				}
				if injectCloseFailure {
					checkExplicitCloseRetry(t, owner, stream, activeWire, clock)
				}
				if u := owner.Usage(); u.ApplicationStreams != 0 || u.StreamBytes != 0 || u.PendingAdmissions != 0 {
					t.Fatal("deadline cleanup left owned work")
				}
				if injectCloseFailure {
					fmt.Println("STAGE4_CLOSE_RETRY_PASS injected=true retained=1 retry=1 streams=0")
				}
			}
		}
		if err := owner.Retire(); err != nil {
			t.Fatal(err)
		}
		if outage && input.R2 {
			// Try the same shape of successor accepted after a temporary outage.
			// These candidate fields are a negative fixture, never an issued permit.
			if err := owner.Reopen(); err != nil {
				t.Fatal(err)
			}
			candidate := input.Registration
			candidate.Generation++
			candidate.Session[0] ^= 1
			if err := owner.Bind(candidate, input.Mapping, permission); !errors.Is(err, session.ErrDevelopmentRegistration) {
				t.Fatal("source recovery erased verified R2 denial")
			}
			if err := owner.Retire(); err != nil {
				t.Fatal(err)
			}
		}
		if outage && input.R2 {
			fmt.Println("STAGE4_OUTAGE_R2_PASS successor_rejected=true")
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
	expectedOpens := sessions
	if saturation {
		expectedOpens += 63
	}
	if opens != expectedOpens {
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
	if saturation {
		fmt.Println("STAGE4_BOUND_PASS pending=4 streams=8 credits=64")
	}
	if outage && sessions == 2 {
		fmt.Println("STAGE4_OUTAGE_PASS fresh=1 stale_rejected=1 blocked_read_deadline=exact")
	}
	fmt.Printf("STAGE4_WORK_PASS sessions=%d application_wire=quic authority_handoff=private_fixture_ipc owned=0\n", sessions)
}

// Keep the primary credited stream active across all three admission boundaries.
func checkSaturation(t *testing.T, ctx context.Context, owner *streamclient.DevelopmentOwnedChannel, primary *session.ApplicationStream, opened <-chan struct{}, opens *int) {
	t.Helper()
	type result struct {
		stream *session.ApplicationStream
		err    error
	}
	done := make(chan result, 4)
	reject := func(want error, pending, active int) {
		t.Helper()
		before := owner.Usage()
		calls := *opens
		if before.PendingAdmissions != pending || before.ApplicationStreams != active {
			t.Fatalf("unexpected saturation usage: %+v", before)
		}
		if _, err := owner.Open(ctx); !errors.Is(err, want) || owner.Usage() != before || *opens != calls {
			t.Fatalf("excess admission changed ownership or opened wire: %v", err)
		}
	}
	for i := 0; i < 4; i++ {
		go func() { s, err := owner.Open(ctx); done <- result{s, err} }()
		select {
		case <-opened:
		case <-ctx.Done():
			t.Fatal("pending admission did not open wire")
		}
	}
	reject(session.ErrStreamCapacity, 4, 1)
	if _, err := primary.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	var held []*session.ApplicationStream
	for i := 0; i < 4; i++ {
		select {
		case r := <-done:
			if r.err != nil {
				t.Fatal(r.err)
			}
			held = append(held, r.stream)
		case <-ctx.Done():
			t.Fatal("pending admission did not complete")
		}
	}
	open := func() *session.ApplicationStream {
		t.Helper()
		s, err := owner.Open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	for len(held) < 7 {
		held = append(held, open())
	}
	reject(session.ErrStreamCapacity, 0, 8)
	for _, s := range held {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for i := 8; i < session.StreamCreditCount; i++ {
		if err := open().Close(); err != nil {
			t.Fatal(err)
		}
	}
	reject(session.ErrCreditExhausted, 0, 1)
}

func checkExplicitCloseRetry(t *testing.T, owner *streamclient.DevelopmentOwnedChannel, stream *session.ApplicationStream, activeWire *observedReplyWire, clock *stage4Clock) {
	t.Helper()
	u := owner.Usage()
	if activeWire.closeCalls != 1 || stream.State() != session.ApplicationStreamFailed || u.ApplicationStreams != 1 || u.StreamBytes == 0 || u.PendingAdmissions != 0 {
		t.Fatalf("unconfirmed close lost ownership: calls=%d usage=%+v", activeWire.closeCalls, u)
	}
	if !errors.Is(owner.Work.Release(), session.ErrDevelopmentCleanup) || !errors.Is(owner.Reopen(), session.ErrDevelopmentCleanup) {
		t.Fatal("unconfirmed close allowed release or replacement")
	}
	clock.advance(clock.now + 1)
	if owner.Usage() != u || activeWire.closeCalls != 1 {
		t.Fatal("cleanup changed before explicit retry")
	}
	if err := stream.Close(); err != nil {
		t.Fatalf("retry closing owned QUIC stream: %v", err)
	}
	if activeWire.closeCalls != 2 || stream.State() != session.ApplicationStreamClosed {
		t.Fatal("retry did not close the same stream")
	}
	if u := owner.Usage(); u.ApplicationStreams != 0 || u.StreamBytes != 0 || u.PendingAdmissions != 0 {
		t.Fatal("retry left owned work")
	}
}

type observedReplyWire struct {
	wirepeer.ApplicationStream
	started       *chan struct{}
	failNextClose bool
	closeCalls    int
}

// Simulate one unconfirmed close before calling the real QUIC send-side close.
func (w *observedReplyWire) Close() error {
	w.closeCalls++
	if w.failNextClose {
		w.failNextClose = false
		return errors.New("fixture: QUIC close unconfirmed")
	}
	return w.ApplicationStream.Close()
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
