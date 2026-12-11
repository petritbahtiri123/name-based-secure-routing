//go:build connector_development

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func developmentRig(t *testing.T) (*fixture, ServiceChannelSnapshot, *DevelopmentRegistrationWork) {
	t.Helper()
	f := newFixture(t)
	ts := f.createTS(t, 1)
	sc := f.createSC(t, f.channelRequest(ts.Generation, 1))
	now := f.clock.now
	b, err := f.manager.BindDevelopmentRegistration(sc, DevelopmentRegistrationFixture{Session: [16]byte{1}, Generation: 1, Service: sc.ServiceDigest, Expires: now + 6, Eligible: true}, DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: sc.ServiceDigest, ServiceDigest: sc.ServiceDigest, Expires: now + 30, RequestDeadline: now + 40, CompletionGrace: 6})
	if err != nil {
		t.Fatal(err)
	}
	return f, sc, b
}
func developmentOpen(t *testing.T, f *fixture, sc ServiceChannelSnapshot, id corestate.StreamID) *ApplicationStream {
	t.Helper()
	channel := f.manager.sessions[sc.Generation].channels[sc.Handle].wire.(*testWireChannel)
	channel.next = &testApplicationWire{id: id, read: []byte{0}}
	s, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func TestDevelopmentRegistrationExpiryPreservesIndependentWork(t *testing.T) {
	f, sc, b := developmentRig(t)
	start := f.clock.now
	s := developmentOpen(t, f, sc, 4)
	f.clock.now = start + 6
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle); err == nil {
		t.Fatal("expired registration admitted work")
	}
	if _, err := s.Write([]byte("authorized work")); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(); err == nil {
		t.Fatal("released active owner")
	}
	f.clock.now = start + 12
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Write([]byte("expired work")); err == nil {
		t.Fatal("deadline extended")
	}
	if f.manager.Usage().ApplicationStreams != 0 {
		t.Fatal("stream retained after confirmed cleanup")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}
func TestDevelopmentRegistrationDenyDuringProof(t *testing.T) {
	f, sc, b := developmentRig(t)
	f.opener.channels[0].next = &testApplicationWire{id: 4, read: []byte{0}, beforeRead: func() {
		if err := b.DenyNewUse(b.Registration(), f.clock.now); err != nil && !errors.Is(err, ErrDevelopmentCleanup) {
			t.Fatal(err)
		}
	}}
	if _, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle); err == nil {
		t.Fatal("late acceptance bypassed denial")
	}
	if f.manager.Usage().ApplicationStreams != 0 || f.manager.Usage().PendingAdmissions != 0 {
		t.Fatal("pending owner leaked")
	}
	if err := f.gate.Validate(authority.AuthorityGeneration(sc.AuthorityGeneration)); err != nil {
		t.Fatal("registration denial invalidated application authority")
	}
}
func TestDevelopmentRegistrationUsesRealCreditBound(t *testing.T) {
	f, sc, b := developmentRig(t)
	for i := 0; i < StreamCreditCount; i++ {
		if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); !errors.Is(err, ErrCreditExhausted) {
		t.Fatal(err)
	}
	if err := b.DenyNewUse(b.Registration(), f.clock.now); err != nil && !errors.Is(err, ErrDevelopmentCleanup) {
		t.Fatal(err)
	}
	if _, err := f.manager.BeginCreditRefill(sc.Generation, sc.Handle); err == nil {
		t.Fatal("denied registration refilled credits")
	}
	if err := b.Release(); err == nil {
		t.Fatal("outstanding credit ownership released")
	}
}
func TestDevelopmentRegistrationRejectsStaleOwnerAndRollback(t *testing.T) {
	f, sc, b := developmentRig(t)
	old := b.Registration()
	old.Generation++
	if err := b.DenyNewUse(old, f.clock.now); err == nil {
		t.Fatal("stale callback accepted")
	}
	f.clock.now--
	if err := b.Poll(); err == nil {
		t.Fatal("clock rollback accepted")
	}
	f.clock.now += 2
	if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); err == nil {
		t.Fatal("clock latch cleared")
	}
}

func TestDevelopmentRegistrationFailedCloseRetainsOwner(t *testing.T) {
	f, sc, b := developmentRig(t)
	s := developmentOpen(t, f, sc, 4)
	wire := f.opener.channels[0].next
	wire.closeError = errors.New("fixture close failure")
	if err := b.Terminate(b.Registration()); err == nil {
		t.Fatal("failed cleanup reported success")
	}
	if f.manager.Usage().ApplicationStreams != 1 {
		t.Fatal("failed close lost ownership")
	}
	if _, err := s.Write([]byte("terminated")); err == nil {
		t.Fatal("terminated work wrote")
	}
	if err := f.manager.CloseTransportSession(sc.Generation); err == nil {
		t.Fatal("transport cleanup bypass")
	}
	if err := b.Release(); err == nil {
		t.Fatal("cleanup debt released")
	}
	wire.mu.Lock()
	wire.closeError = nil
	wire.mu.Unlock()
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.CloseTransportSession(sc.Generation); err != nil {
		t.Fatal(err)
	}
	if u := f.manager.Usage(); u.Sessions != 0 || u.Channels != 0 || u.ApplicationStreams != 0 {
		t.Fatal(u)
	}
}
func TestDevelopmentRegistrationPendingTermination(t *testing.T) {
	f, sc, b := developmentRig(t)
	wire := &testApplicationWire{id: 4, readStarted: make(chan struct{}), closeSignal: make(chan struct{})}
	f.opener.channels[0].next = wire
	done := make(chan error, 1)
	go func() {
		_, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle)
		done <- err
	}()
	select {
	case <-wire.readStarted:
	case <-time.After(time.Second):
		t.Fatal("no pending admission")
	}
	if err := b.Terminate(b.Registration()); err != nil && !errors.Is(err, ErrDevelopmentCleanup) {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pending work admitted")
		}
	case <-time.After(time.Second):
		t.Fatal("pending work not cancelled")
	}
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}
func TestDevelopmentRegistrationNoDuplicateOrReplayedRegistration(t *testing.T) {
	f, sc, b := developmentRig(t)
	other := f.createSC(t, f.channelRequest(sc.Generation, 2))
	reg := b.Registration()
	reg.Service = other.ServiceDigest
	if _, err := f.manager.BindDevelopmentRegistration(other, reg, b.permission); err == nil {
		t.Fatal("second fixture registration owner")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
	next := f.createSC(t, f.channelRequest(sc.Generation, 1))
	if _, err := f.manager.BindDevelopmentRegistration(next, b.Registration(), b.permission); err == nil {
		t.Fatal("old registration resurrected")
	}
	reg = b.Registration()
	reg.Generation++
	reg.Session = [16]byte{2}
	successor, err := f.manager.BindDevelopmentRegistration(next, reg, b.permission)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Terminate(b.Registration()); err == nil {
		t.Fatal("stale callback targeted successor")
	}
	if _, err := f.manager.ReserveStreamCredit(next.Generation, next.Handle); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.CloseServiceChannel(next.Generation, next.Handle); err != nil {
		t.Fatal(err)
	}
	_ = successor
}

// Faulting opener returns an allocated wire with an error; ownership must still
// reach the cleanup gate, even though no preface or application data was sent.
type developmentFailedOpen struct {
	*testWireChannel
	wire WireApplicationStream
}

func (c developmentFailedOpen) OpenApplicationStream(context.Context) (WireApplicationStream, error) {
	return c.wire, ErrTransport
}
func TestDevelopmentRegistrationFailedOpenRetainsCleanupDebt(t *testing.T) {
	f, sc, b := developmentRig(t)
	wire := &testApplicationWire{id: 4, closeError: errors.New("fixture close failure")}
	b.channel.wire = developmentFailedOpen{f.opener.channels[0], wire}
	if _, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle); err == nil {
		t.Fatal("failed open admitted")
	}
	if f.manager.Usage().PendingAdmissions != 1 {
		t.Fatal("failed-open cleanup debt lost")
	}
	if err := b.Release(); err == nil {
		t.Fatal("failed-open ownership released")
	}
	wire.mu.Lock()
	wire.closeError = nil
	wire.mu.Unlock()
	if err := b.Terminate(b.Registration()); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}
func TestDevelopmentRegistrationDenyKeepsOriginalDeadline(t *testing.T) {
	f, sc, b := developmentRig(t)
	start := f.clock.now
	s := developmentOpen(t, f, sc, 4)
	if err := b.DenyNewUse(b.Registration(), start); err != nil {
		t.Fatal(err)
	}
	f.clock.now = start + 5
	if err := b.DenyNewUse(b.Registration(), f.clock.now); err != nil && !errors.Is(err, ErrDevelopmentCleanup) {
		t.Fatal(err)
	}
	if s.State() != ApplicationStreamAccepted {
		t.Fatal("work closed before bound")
	}
	f.clock.now = start + 6
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if s.State() != ApplicationStreamClosed {
		t.Fatal("repeated denial extended grace")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}
func TestDevelopmentRegistrationApplicationAuthorityStillRequired(t *testing.T) {
	f, sc, b := developmentRig(t)
	_ = developmentOpen(t, f, sc, 4)
	f.gate.invalidate()
	if err := b.Poll(); err == nil {
		t.Fatal("independent application authority bypass")
	}
	if f.manager.Usage().ApplicationStreams != 0 {
		t.Fatal("invalid application authority kept work")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}

type developmentDelayedOpen struct {
	*testWireChannel
	started, resume chan struct{}
	wire            WireApplicationStream
}

func (c developmentDelayedOpen) OpenApplicationStream(context.Context) (WireApplicationStream, error) {
	close(c.started)
	<-c.resume
	return c.wire, nil
}
func TestDevelopmentRegistrationCannotReleaseInFlightOpen(t *testing.T) {
	f, sc, b := developmentRig(t)
	started, resume := make(chan struct{}), make(chan struct{})
	wire := &testApplicationWire{id: 4, read: []byte{0}, closeError: errors.New("fixture close failure")}
	b.channel.wire = developmentDelayedOpen{f.opener.channels[0], started, resume, wire}
	done := make(chan error, 1)
	go func() {
		_, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle)
		done <- err
	}()
	<-started
	err := b.Terminate(b.Registration())
	retained := f.manager.Usage().PendingAdmissions == 1
	close(resume)
	if openErr := <-done; openErr == nil {
		t.Fatal("late open accepted")
	}
	if !errors.Is(err, ErrDevelopmentCleanup) || !retained {
		t.Fatal("unreturned opener released ownership")
	}
	if err := b.Release(); err == nil {
		t.Fatal("late failed close not retained")
	}
	wire.mu.Lock()
	wire.closeError = nil
	wire.mu.Unlock()
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}

type developmentBlockingClose struct {
	WireApplicationStream
	started, resume chan struct{}
	once            sync.Once
}

func (w *developmentBlockingClose) Close() error {
	w.once.Do(func() { close(w.started) })
	<-w.resume
	return w.WireApplicationStream.Close()
}
func TestDevelopmentRegistrationTerminationDisablesAllBeforeCleanup(t *testing.T) {
	f, sc, b := developmentRig(t)
	first := developmentOpen(t, f, sc, 4)
	second := developmentOpen(t, f, sc, 8)
	started, resume := make(chan struct{}), make(chan struct{})
	// A failed pending cleanup is visited before accepted streams, independent of
	// map iteration. Hold it to test that ALL accepted streams are already denied.
	fault := &testApplicationWire{id: 12, closeError: errors.New("fixture pending cleanup")}
	b.channel.wire = developmentFailedOpen{f.opener.channels[0], fault}
	if _, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle); err == nil {
		t.Fatal("expected failed open")
	}
	fault.mu.Lock()
	fault.closeError = nil
	fault.mu.Unlock()
	pendingWire := &developmentBlockingClose{WireApplicationStream: fault, started: started, resume: resume}
	f.manager.mu.Lock()
	if len(b.channel.pending) != 1 {
		t.Fatal("missing real pending cleanup")
	}
	for _, pending := range b.channel.pending {
		pending.wire = pendingWire
	}
	f.manager.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- b.Terminate(b.Registration()) }()
	<-started
	_, writeErr := first.Write([]byte("must reject"))
	_, readErr := second.Read(make([]byte, 1))
	retained := f.manager.Usage().ApplicationStreams == 2
	close(resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if writeErr == nil || readErr == nil || !retained {
		t.Fatal("termination left accepted work during blocked cleanup")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
}
func TestDevelopmentRegistrationSuccessorCannotClearDenialOrClockFloor(t *testing.T) {
	for _, mode := range []string{"deny", "rollback"} {
		t.Run(mode, func(t *testing.T) {
			f, sc, b := developmentRig(t)
			if mode == "deny" {
				if err := b.DenyNewUse(b.Registration(), f.clock.now); err != nil {
					t.Fatal(err)
				}
				if err := b.WithdrawForSourceOutage(b.Registration(), f.clock.now); err != nil {
					t.Fatal(err)
				}
			}
			if err := b.Release(); err != nil {
				t.Fatal(err)
			}
			next := f.createSC(t, f.channelRequest(sc.Generation, 1))
			reg := b.Registration()
			reg.Generation++
			reg.Session = [16]byte{2}
			if mode == "rollback" {
				f.clock.now--
			}
			if _, err := f.manager.BindDevelopmentRegistration(next, reg, b.permission); err == nil {
				t.Fatal("successor cleared retained denial/time")
			}
		})
	}
}

func TestDevelopmentRegistrationBindingAndPermissionRejects(t *testing.T) {
	for _, kind := range []string{"service", "mapped-service", "core-service", "channel", "authority", "session", "generation", "ineligible", "expired-registration", "expired-work", "expired-request", "profile", "zero-grace", "overflow"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			ts := f.createTS(t, 1)
			sc := f.createSC(t, f.channelRequest(ts.Generation, 1))
			now := f.clock.now
			reg := DevelopmentRegistrationFixture{Session: [16]byte{1}, Generation: 1, Service: sc.ServiceDigest, Expires: now + 6, Eligible: true}
			permission := DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: sc.ServiceDigest, ServiceDigest: sc.ServiceDigest, Expires: now + 30, RequestDeadline: now + 40, CompletionGrace: 6}
			switch kind {
			case "service":
				reg.Service[0] ^= 1
			case "mapped-service":
				permission.RegisteredService[0] ^= 1
			case "core-service":
				permission.ServiceDigest[0] ^= 1
			case "channel":
				sc.ChannelGeneration++
			case "authority":
				sc.AuthorityGeneration++
			case "session":
				reg.Session = [16]byte{}
			case "generation":
				reg.Generation = 0
			case "ineligible":
				reg.Eligible = false
			case "expired-registration":
				reg.Expires = now
			case "expired-work":
				permission.Expires = now
			case "expired-request":
				permission.RequestDeadline = now
			case "profile":
				permission.Profile = "unassigned"
			case "zero-grace":
				permission.CompletionGrace = 0
			case "overflow":
				permission.CompletionGrace = ^uint64(0)
			}
			if _, err := f.manager.BindDevelopmentRegistration(sc, reg, permission); err == nil {
				t.Fatal("invalid binding/permission accepted")
			}
			if f.manager.registrationOwner != nil {
				t.Fatal("rejected binding changed owner")
			}
		})
	}
}

// Private local harness IPC carries observations, never a wire authorization.
// Application authority and application wire remain explicitly supplied fixtures.
func TestDevelopmentRegistrationNativeProcess(t *testing.T) {
	if os.Getenv("NBSR_STAGE4_WORK_FIXTURE") != "1" {
		t.Skip("opt-in native observation worker")
	}
	f := newFixture(t)
	ts := f.createTS(t, 1)
	decoder := json.NewDecoder(os.Stdin)
	var originalService [32]byte
	for attempt := uint64(1); attempt <= 2; attempt++ {
		var input struct {
			Now          uint64
			Mapping      DevelopmentServiceNameFixture
			Registration DevelopmentRegistrationFixture
		}
		if decoder.Decode(&input) != nil || input.Registration.Generation != attempt || input.Registration.Expires != input.Now+1 {
			t.Fatal("invalid native observation fixture")
		}
		if attempt == 1 {
			originalService = input.Registration.Service
		} else if input.Registration.Service != originalService {
			t.Fatal("service changed")
		}
		request := f.channelRequest(ts.Generation, 1)
		// Reuse the independent test grant convention with the native-derived
		// digest; no registration observation creates application authority.
		request.ServiceDigest = input.Mapping.Digest
		request.RouteGrantDigest[0] = request.ServiceDigest[0] + 10
		sc := f.createSC(t, request)
		f.clock.now = input.Now
		work, err := f.manager.BindDevelopmentNamedRegistration(sc, input.Registration, input.Mapping, DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: input.Registration.Service, ServiceDigest: sc.ServiceDigest, Expires: input.Now + 30, RequestDeadline: input.Now + 40, CompletionGrace: 6})
		if err != nil {
			t.Fatal(err)
		}
		stream := developmentOpen(t, f, sc, corestate.StreamID(4*attempt))
		if _, err := stream.Write([]byte("named-application-wire-fixture")); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("STAGE4_WORK_REGISTERED session=%d streams=1\n", attempt)
		var loss struct {
			Now     uint64
			Expired bool
		}
		if decoder.Decode(&loss) != nil || loss.Now < input.Now || loss.Now > input.Now+1 || loss.Expired != (attempt == 1) {
			t.Fatal("invalid loss fixture")
		}
		f.clock.now = loss.Now
		if loss.Expired {
			if loss.Now != input.Registration.Expires {
				t.Fatal("expiry not exact")
			}
			if err := work.Poll(); err != nil {
				t.Fatal(err)
			}
			if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); err == nil {
				t.Fatal("expired registration admitted credit")
			}
			if stream.State() != ApplicationStreamAccepted {
				t.Fatal("registration expiry revoked independent work")
			}
		}
		// Observed transport loss now explicitly cancels its actual owned work.
		if err := f.manager.CloseServiceChannel(sc.Generation, sc.Handle); err != nil {
			t.Fatal(err)
		}
		if _, err := stream.Write([]byte("after-loss")); err == nil {
			t.Fatal("closed transport work survived")
		}
		if u := f.manager.Usage(); u.Channels != 0 || u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
			t.Fatal(u)
		}
		fmt.Printf("STAGE4_WORK_CLEANED session=%d streams=0 pending=0\n", attempt)
	}
	if err := f.manager.CloseTransportSession(ts.Generation); err != nil {
		t.Fatal(err)
	}
	if f.manager.Usage().Sessions != 0 {
		t.Fatal("session leak")
	}
	fmt.Println("STAGE4_WORK_PASS sessions=2 application_wire=fixture authority_handoff=private_fixture_ipc owned=0")
}

func TestDevelopmentRegistrationDistinctServiceMapping(t *testing.T) {
	f := newFixture(t)
	ts := f.createTS(t, 1)
	sc := f.createSC(t, f.channelRequest(ts.Generation, 1))
	reg := DevelopmentRegistrationFixture{Session: [16]byte{1}, Generation: 1, Service: bytes32(99), Expires: f.clock.now + 6, Eligible: true}
	permission := DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: reg.Service, ServiceDigest: sc.ServiceDigest, Expires: f.clock.now + 30, RequestDeadline: f.clock.now + 40, CompletionGrace: 6}
	b, err := f.manager.BindDevelopmentRegistration(sc, reg, permission)
	if err != nil {
		t.Fatal("explicit fixture mapping must not alias registration identity to Core service digest", err)
	}
	_ = developmentOpen(t, f, sc, 4)
	if err := f.manager.CloseServiceChannel(sc.Generation, sc.Handle); err != nil {
		t.Fatal(err)
	}
	_ = b
}

func TestDevelopmentNamedRegistrationRejectsMappingDrift(t *testing.T) {
	for _, kind := range []string{"valid", "name", "noncanonical", "service", "digest", "channel", "permission"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			ts := f.createTS(t, 1)
			request := f.channelRequest(ts.Generation, 1)
			name, err := resolution.CanonicalizePresentationName("svc.example")
			if err != nil {
				t.Fatal(err)
			}
			request.ServiceDigest = resolution.DigestCanonicalName(name)
			request.RouteGrantDigest[0] = request.ServiceDigest[0] + 10
			sc := f.createSC(t, request)
			reg := DevelopmentRegistrationFixture{Service: [32]byte{9}, Session: [16]byte{1}, Generation: 1, Expires: f.clock.now + 6, Eligible: true}
			mapping := DevelopmentServiceNameFixture{Name: "svc.example", Service: reg.Service, Digest: request.ServiceDigest}
			permission := DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: reg.Service, ServiceDigest: sc.ServiceDigest, Expires: f.clock.now + 30, RequestDeadline: f.clock.now + 40, CompletionGrace: 6}
			switch kind {
			case "name":
				mapping.Name = "other.example"
			case "noncanonical":
				mapping.Name = "SVC.EXAMPLE"
			case "service":
				mapping.Service[0]++
			case "digest":
				mapping.Digest[0]++
			case "channel":
				sc.ServiceDigest[0]++
			case "permission":
				permission.ServiceDigest[0]++
			}
			before := f.manager.Usage()
			_, err = f.manager.BindDevelopmentNamedRegistration(sc, reg, mapping, permission)
			if kind == "valid" {
				if err != nil {
					t.Fatal(err)
				}
			} else {
				if err == nil {
					t.Fatal("mapping drift accepted")
				}
				if f.manager.Usage() != before || f.manager.registrationOwner != nil {
					t.Fatal("rejected mapping mutated ownership")
				}
			}
			if err := f.manager.CloseServiceChannel(ts.Generation, sc.Handle); err != nil {
				t.Fatal(err)
			}
			if err := f.manager.CloseTransportSession(ts.Generation); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type recordingDeadlineClock struct {
	*testClock
	fire  func()
	stops int
}

func (c *recordingDeadlineClock) AfterUnixFunc(_ uint64, f func()) func() {
	c.fire = f
	return func() { c.stops++ }
}

type registrationValidationProbe struct {
	AuthorityBarrier
	before func()
}

func (g registrationValidationProbe) Validate(gen authority.AuthorityGeneration) error {
	g.before()
	return g.AuthorityBarrier.Validate(gen)
}

func TestRegistrationTimerCleanupAndSuccessor(t *testing.T) {
	for _, inFlight := range []bool{false, true} {
		t.Run(fmt.Sprintf("callback_in_flight_%t", inFlight), func(t *testing.T) {
			f := newFixture(t)
			clock := &recordingDeadlineClock{testClock: f.clock}
			f.manager.clock = clock
			ts := f.createTS(t, 1)
			bind := func(g byte) (ServiceChannelSnapshot, *DevelopmentRegistrationWork) {
				sc := f.createSC(t, f.channelRequest(ts.Generation, 1))
				reg := DevelopmentRegistrationFixture{Session: [16]byte{g}, Generation: uint64(g), Service: sc.ServiceDigest, Expires: clock.now + 6, Eligible: true}
				p := DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: sc.ServiceDigest, ServiceDigest: sc.ServiceDigest, Expires: clock.now + 30, RequestDeadline: clock.now + 40, CompletionGrace: 6}
				b, err := f.manager.BindDevelopmentRegistration(sc, reg, p)
				if err != nil {
					t.Fatal(err)
				}
				return sc, b
			}
			_, old := bind(1)
			fire := clock.fire
			entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			f.manager.authority = registrationValidationProbe{f.gate, func() {
				if calls.Add(1) == 1 {
					if inFlight {
						close(entered)
						<-resume
					} else if clock.stops != 1 {
						t.Error("cleanup reached authority validation with timer armed")
					}
				}
			}}
			if inFlight {
				go func() { fire(); close(done) }()
				<-entered
			}
			if err := old.Release(); err != nil {
				t.Fatal(err)
			}
			sc, successor := bind(2)
			stream := developmentOpen(t, f, sc, 4)
			before := f.manager.Usage()
			if inFlight {
				close(resume)
				<-done
			} else {
				fire()
			}
			if got := f.manager.Usage(); got != before || stream.State() != ApplicationStreamAccepted || successor.cancelTimer == nil {
				t.Fatalf("stale callback affected successor: %+v", got)
			}
			if err := f.manager.CloseServiceChannel(ts.Generation, sc.Handle); err != nil {
				t.Fatal(err)
			}
			expectedStops := 2
			if inFlight {
				expectedStops = 1
			}
			if clock.stops != expectedStops {
				t.Fatalf("timer stops=%d, want %d", clock.stops, expectedStops)
			}
		})
	}
}

func TestR2FailedStreamCloseRequiresExplicitRetry(t *testing.T) {
	f, sc, work := developmentRig(t)
	stream := developmentOpen(t, f, sc, 4)
	wire := f.opener.channels[0].next
	clock := &recordingDeadlineClock{testClock: f.clock}
	f.manager.mu.Lock()
	f.manager.clock = clock
	work.scheduleLocked(false)
	f.manager.mu.Unlock()

	// Pause an already-dispatched timer in the authority check. Stopping the
	// timer during R2 termination cannot recall this callback.
	entered, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	f.manager.authority = registrationValidationProbe{f.gate, func() {
		if calls.Add(1) == 1 {
			close(entered)
			<-resume
		}
	}}
	clock.now = work.Registration().Expires
	go func() { clock.fire(); close(done) }()
	<-entered
	wire.closeError = errors.New("fixture: first close unconfirmed")
	err := work.Terminate(work.Registration())
	wire.closeError = nil
	close(resume)
	<-done
	if !errors.Is(err, ErrDevelopmentCleanup) {
		t.Fatalf("first termination: %v", err)
	}
	channel := f.manager.sessions[sc.Generation].channels[sc.Handle]
	checkOwner := func() {
		t.Helper()
		if channel.streams[stream.StreamID()] != stream || channel.credits.current.active != 1 || wire.closed || stream.State() != ApplicationStreamFailed {
			t.Fatal("implicit retry released the failed stream or its credit")
		}
	}
	checkOwner()
	if err := work.Terminate(work.Registration()); !errors.Is(err, ErrDevelopmentCleanup) {
		t.Fatalf("repeated termination: %v", err)
	}
	checkOwner()
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	if !wire.closed || stream.State() != ApplicationStreamClosed || len(channel.streams) != 0 || channel.credits.current.active != 0 {
		t.Fatal("explicit retry did not release stream and credit")
	}
	if err := work.Release(); err != nil {
		t.Fatal(err)
	}
}
