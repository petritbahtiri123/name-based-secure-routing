//go:build connector_development

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"os"
	"testing"
	"time"
)

func TestDevelopmentRegistrationRejectsUnknownRevocationEffects(t *testing.T) {
	for _, effect := range []string{"", "1", "4", "terminate", "unknown"} {
		f, sc, b := developmentRig(t)
		if err := applyDevelopmentRevocationEffect(b, b.Registration(), effect, f.clock.now); !errors.Is(err, ErrDevelopmentRegistration) {
			t.Fatal(effect, err)
		}
		if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); err != nil {
			t.Fatal("invalid effect changed admission", err)
		}
		if err := f.manager.CloseServiceChannel(sc.Generation, sc.Handle); err != nil {
			t.Fatal(err)
		}
	}
}

// Test-only semantic IPC adapter. It accepts no Core/federation numeric enum.
func applyDevelopmentRevocationEffect(b *DevelopmentRegistrationWork, owner DevelopmentRegistrationFixture, effect string, at uint64) error {
	switch effect {
	case "deny-new-use":
		return b.DenyNewUse(owner, at)
	case "terminate-active-use":
		return b.Terminate(owner)
	default:
		return ErrDevelopmentRegistration
	}
}

type developmentR2Input struct {
	Mapping      *DevelopmentServiceNameFixture
	Now          uint64
	Registration DevelopmentRegistrationFixture
	State        string
}
type developmentR2Event struct {
	At           uint64
	Registration DevelopmentRegistrationFixture
	Effect       string
}

func exerciseDevelopmentR2(t *testing.T, input developmentR2Input, event func() developmentR2Event) {
	t.Helper()
	f := newFixture(t)
	ts := f.createTS(t, 1)
	request := f.channelRequest(ts.Generation, 1)
	if input.Mapping != nil {
		request.ServiceDigest = input.Mapping.Digest
		request.RouteGrantDigest[0] = request.ServiceDigest[0] + 10
	}
	sc := f.createSC(t, request)
	f.clock.now = input.Now
	permission := DevelopmentWorkPermissionFixture{Profile: "fixture-profile", RegisteredService: input.Registration.Service, ServiceDigest: sc.ServiceDigest, Expires: input.Now + 30, RequestDeadline: input.Now + 40, CompletionGrace: 6}
	var b *DevelopmentRegistrationWork
	var err error
	if input.Mapping != nil {
		b, err = f.manager.BindDevelopmentNamedRegistration(sc, input.Registration, *input.Mapping, permission)
	} else {
		b, err = f.manager.BindDevelopmentRegistration(sc, input.Registration, permission)
	}
	if err != nil {
		t.Fatal(err)
	}
	var stream *ApplicationStream
	var done chan error
	var fault *testApplicationWire
	switch input.State {
	case "idle":
	case "connecting":
		wire := &testApplicationWire{id: 4, readStarted: make(chan struct{}), closeSignal: make(chan struct{})}
		f.opener.channels[0].next = wire
		done = make(chan error, 1)
		go func() {
			_, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle)
			done <- err
		}()
		select {
		case <-wire.readStarted:
		case <-time.After(time.Second):
			t.Fatal("admission not pending")
		}
	case "credit-blocked":
		for i := 0; i < StreamCreditCount; i++ {
			if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); !errors.Is(err, ErrCreditExhausted) {
			t.Fatal("credit limit", err)
		}
		if f.manager.Usage().PendingAdmissions != 0 {
			t.Fatal("hidden credit queue")
		}
	case "active", "active-close-failure":
		stream = developmentOpen(t, f, sc, 4)
		if input.State == "active-close-failure" {
			fault = f.opener.channels[0].next
			fault.closeError = errors.New("named close-failure fixture")
		}
	default:
		t.Fatal("unknown state fixture")
	}
	ev := event()
	if ev.At != input.Now || ev.Registration != input.Registration {
		t.Fatal("event owner/time binding")
	}
	err = applyDevelopmentRevocationEffect(b, ev.Registration, ev.Effect, ev.At)
	if err != nil && !errors.Is(err, ErrDevelopmentCleanup) {
		t.Fatal(err)
	}
	if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); !errors.Is(err, ErrDevelopmentRegistration) {
		t.Fatal("revoked admission", err)
	}
	if _, err := f.manager.BeginCreditRefill(sc.Generation, sc.Handle); !errors.Is(err, ErrDevelopmentRegistration) {
		t.Fatal("revoked refill", err)
	}
	if done != nil {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("pending admission survived")
			}
		case <-time.After(time.Second):
			t.Fatal("pending cancellation")
		}
	}
	if ev.Effect == "deny-new-use" && stream != nil {
		if _, err := stream.Write([]byte("still independently authorized fixture work")); err != nil {
			t.Fatal(err)
		}
		f.clock.now = input.Now + 5
		if err := b.Poll(); err != nil {
			t.Fatal(err)
		}
		if stream.State() != ApplicationStreamAccepted {
			t.Fatal("early drain")
		}
		f.clock.now = input.Now + 6
	}
	err = b.Poll()
	if fault != nil {
		if !errors.Is(err, ErrDevelopmentCleanup) || f.manager.Usage().ApplicationStreams != 1 {
			t.Fatal("failed cleanup not retained", err)
		}
		if _, err := stream.Write([]byte("terminated")); err == nil {
			t.Fatal("failed-close work writable")
		}
		if err := b.Release(); err == nil {
			t.Fatal("failed owner released")
		}
		fault.mu.Lock()
		fault.closeError = nil
		fault.mu.Unlock()
		if err := b.Poll(); err != nil {
			t.Fatal(err)
		}
	} else if err != nil {
		t.Fatal(err)
	}
	if stream != nil && stream.State() != ApplicationStreamClosed {
		t.Fatal("active work survived deadline/termination")
	}
	if err := f.manager.CloseServiceChannel(sc.Generation, sc.Handle); err != nil {
		t.Fatal(err)
	}
	// Even a fresh session/generation cannot erase the retained negative effect.
	next := f.createSC(t, f.channelRequest(ts.Generation, 1))
	successor := input.Registration
	successor.Generation++
	successor.Session = [16]byte{9}
	successor.Expires = f.clock.now + 60
	if _, err := f.manager.BindDevelopmentRegistration(next, successor, b.permission); err == nil {
		t.Fatal("successor bypassed retained revocation")
	}
	if err := f.manager.CloseServiceChannel(next.Generation, next.Handle); err != nil {
		t.Fatal(err)
	}
	if err := f.manager.CloseTransportSession(ts.Generation); err != nil {
		t.Fatal(err)
	}
	if u := f.manager.Usage(); u.Sessions != 0 || u.Channels != 0 || u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
		t.Fatal(u)
	}
}
func TestDevelopmentRegistrationR2LifecycleMatrix(t *testing.T) {
	for _, effect := range []string{"deny-new-use", "terminate-active-use"} {
		for _, state := range []string{"idle", "connecting", "credit-blocked", "active", "active-close-failure"} {
			t.Run(effect+"/"+state, func(t *testing.T) {
				input := developmentR2Input{Now: 1900000000, Registration: DevelopmentRegistrationFixture{Session: [16]byte{1}, Generation: 1, Service: bytes32(99), Expires: 1900000060, Eligible: true}, State: state}
				exerciseDevelopmentR2(t, input, func() developmentR2Event {
					return developmentR2Event{At: input.Now, Registration: input.Registration, Effect: effect}
				})
			})
		}
	}
}
func TestDevelopmentRegistrationRevocationProcess(t *testing.T) {
	if os.Getenv("NBSR_STAGE4_WORK_FIXTURE") != "1" {
		t.Skip("opt-in verified-native-event fixture worker")
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 32768))
	decoder.DisallowUnknownFields()
	var input developmentR2Input
	if decoder.Decode(&input) != nil {
		t.Fatal("private native owner fixture")
	}
	var effect string
	if input.Mapping == nil {
		t.Fatal("missing native name binding")
	}
	exerciseDevelopmentR2(t, input, func() developmentR2Event {
		fmt.Printf("STAGE4_R2_WORK_READY state=%s\n", input.State)
		var ev developmentR2Event
		if decoder.Decode(&ev) != nil {
			t.Fatal("private native event fixture")
		}
		effect = ev.Effect
		return ev
	})
	fmt.Printf("STAGE4_R2_WORK_PASS effect=%s state=%s owned=0 application_wire=fixture\n", effect, input.State)
}

func TestDevelopmentRegistrationConfiguredAdmissionBounds(t *testing.T) {
	for _, kind := range []string{"pending", "active"} {
		t.Run(kind, func(t *testing.T) {
			f, sc, b := developmentRig(t)
			var completions []chan error
			limit := f.manager.limits.MaxStreams
			if kind == "pending" {
				limit = f.manager.limits.MaxPendingAdmissions
			}
			for i := 0; i < limit; i++ {
				if kind == "active" {
					developmentOpen(t, f, sc, corestate.StreamID(4*(i+1)))
					continue
				}
				wire := &testApplicationWire{id: corestate.StreamID(4 * (i + 1)), readStarted: make(chan struct{}), closeSignal: make(chan struct{})}
				f.opener.channels[0].next = wire
				done := make(chan error, 1)
				completions = append(completions, done)
				go func() {
					_, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle)
					done <- err
				}()
				select {
				case <-wire.readStarted:
				case <-time.After(time.Second):
					t.Fatal("pending slot")
				}
			}
			before, err := f.manager.CreditSnapshot(sc.Generation, sc.Handle)
			if err != nil {
				t.Fatal(err)
			}
			calls := f.opener.channels[0].openCalls
			if _, err := f.manager.OpenApplicationStream(context.Background(), sc.Generation, sc.Handle); !errors.Is(err, ErrStreamCapacity) {
				t.Fatal("configured saturation", err)
			}
			after, _ := f.manager.CreditSnapshot(sc.Generation, sc.Handle)
			if before != after || calls != f.opener.channels[0].openCalls {
				t.Fatal("saturation consumed credit or queued/opened wire")
			}
			err = b.Terminate(b.Registration())
			if err != nil && !errors.Is(err, ErrDevelopmentCleanup) {
				t.Fatal(err)
			}
			for _, done := range completions {
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("cancelled admission passed")
					}
				case <-time.After(time.Second):
					t.Fatal("pending cleanup")
				}
			}
			if err := b.Poll(); err != nil {
				t.Fatal(err)
			}
			if err := b.Release(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestDevelopmentRegistrationSourceOutageKeepsWorkBoundedAndAllowsFreshSuccessor(t *testing.T) {
	f, sc, b := developmentRig(t)
	now := f.clock.now
	s := developmentOpen(t, f, sc, 4)
	if err := b.WithdrawForSourceOutage(b.Registration(), now); err != nil {
		t.Fatal(err)
	}
	if _, err := f.manager.ReserveStreamCredit(sc.Generation, sc.Handle); err == nil {
		t.Fatal("source outage admitted")
	}
	if _, err := s.Write([]byte("independent live permission")); err != nil {
		t.Fatal(err)
	}
	f.clock.now = now + 6
	if err := b.Poll(); err != nil {
		t.Fatal(err)
	}
	if s.State() != ApplicationStreamClosed {
		t.Fatal("outage extended work")
	}
	if err := b.Release(); err != nil {
		t.Fatal(err)
	}
	next := f.createSC(t, f.channelRequest(sc.Generation, 1))
	fresh := b.Registration()
	fresh.Generation++
	fresh.Session = [16]byte{2}
	fresh.Expires = f.clock.now + 6
	successor, err := f.manager.BindDevelopmentRegistration(next, fresh, b.permission)
	if err != nil {
		t.Fatal("temporary outage became revocation", err)
	}
	if err := successor.Release(); err != nil {
		t.Fatal(err)
	}
}
