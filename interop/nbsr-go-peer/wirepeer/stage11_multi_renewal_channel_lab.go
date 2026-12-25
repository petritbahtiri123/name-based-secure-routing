//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

// The existing Go streamowner uses 48 slots per epoch. This lab supports one
// epoch, four simultaneous application streams, and never reuses a spent slot.
const renewalLabSlots = 48
const renewalLabConcurrentStreams = 4
const authorityV3Stream64Slots = 64

// One extra bounded worker and QUIC bidi stream admit a denial even when all
// 64 application streams are live. No extra origin slot is allocated.
const authorityV3Stream64AdmissionWorkers = authorityV3Stream64Slots + 1

// Admission checks the exact frozen deterministic preface, not a caller-selected
// authorization label. Only the one established channel, epoch and stream ID match.
type renewalLabCreditSlots struct {
	mu   sync.Mutex
	used [authorityV3Stream64Slots]bool
	wide bool
}

func (s *renewalLabCreditSlots) admit(channel [16]byte, id uint64, wire []byte) bool {
	if id < 8 || id%4 != 0 || len(wire) == 0 || len(wire) > 64 {
		return false
	}
	limit := renewalLabSlots
	if s.wide {
		limit = authorityV3Stream64Slots
	}
	for slot := 1; slot < limit; slot++ {
		want, err := streamcredit.EncodePreface(channel, 1, 1, uint64(slot), id)
		if err != nil || !bytes.Equal(wire, want) {
			continue
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.used[slot] {
			return false
		}
		s.used[slot] = true
		return true
	}
	return false
}

func serveRenewableLabApplication(ctx context.Context, conn *quic.Conn, pin routeOpenPin, scope routeHandshakeScope, cert *x509.Certificate, origin netip.AddrPort, permit func([32]byte) bool, trace func(*http.Request) (string, bool), observed func(Envelope) bool, fresh ...func([32]byte) bool) error {
	return serveRenewableLabApplicationProfile(ctx, conn, pin, scope, cert, origin, permit, trace, observed, false, false, nil, fresh...)
}
func serveRenewableLabApplicationProfile(ctx context.Context, conn *quic.Conn, pin routeOpenPin, scope routeHandshakeScope, cert *x509.Certificate, origin netip.AddrPort, permit func([32]byte) bool, trace func(*http.Request) (string, bool), observed func(Envelope) bool, wide, refill bool, drop func([32]byte, uint64) bool, fresh ...func([32]byte) bool) error {
	admit := permit
	var extra func([32]byte) bool
	if len(fresh) > 0 && fresh[0] != nil {
		extra = fresh[0]
		admit = extra
	}
	var channel [16]byte
	var control *quic.Stream
	var first *quic.Stream
	var err error
	if refill {
		if !wide {
			return errLiveLab
		}
		first, err = acceptPinnedLocalRoute(ctx, conn, pin, scope, cert, origin, admit, observed, &channel, &control)
	} else {
		first, err = acceptPinnedLocalRoute(ctx, conn, pin, scope, cert, origin, admit, observed, &channel)
	}
	if err != nil {
		return err
	}
	slots := renewalLabCreditSlots{wide: wide}
	slots.used[0] = true
	admission, cancel := context.WithCancel(conn.Context())
	done := make(chan struct{})
	var wg sync.WaitGroup
	var window *authorityRefillWindow
	if refill {
		if control == nil {
			cancel()
			return errLiveLab
		}
		window = newAuthorityRefillWindow(channel)
		wg.Add(1)
		go func() {
			defer wg.Done()
			stop := context.AfterFunc(admission, func() { control.CancelRead(0); control.CancelWrite(0) })
			defer stop()
			for {
				var raw [31]byte
				if _, e := io.ReadFull(control, raw[:]); e != nil {
					// The control stream inherits the hard entitlement deadline.
					// At expiry its read can return before the lease context
					// cancellation callback runs. Do not mask the application's
					// explicit RESET_STREAM with a racing connection close.
					// An unexpected control loss while still authorized remains
					// fail-closed and immediately terminates its own peer.
					if admission.Err() == nil && ctx.Err() == nil && permit(pin.digest) {
						_ = conn.CloseWithError(1, "lab credit refill control closed")
					}
					return
				}
				ch, epoch, ok := decodeAuthorityRefill(raw[:], 1)
				if !ok || ctx.Err() != nil || !admit(pin.digest) || !window.refill(ch, epoch) || ctx.Err() != nil || !admit(pin.digest) {
					_ = conn.CloseWithError(1, "lab credit refill denied")
					return
				}
				// Refill is credit allocation, not permission. A concurrent terminal
				// can invalidate it at any instant; every app admission revalidates.
				if drop != nil && drop(pin.digest, epoch) {
					_ = conn.CloseWithError(1, "lab credit refill ambiguous")
					return
				}
				grant := encodeAuthorityRefill(ch, epoch, 2)
				if n, e := control.Write(grant[:]); e != nil || n != len(grant) {
					_ = conn.CloseWithError(1, "lab credit refill ambiguous")
					return
				}
			}
		}()
	}
	// Keep the revoked connection briefly only to give valid new stream
	// attempts an explicit credit denial; application context is already canceled.
	go func() {
		defer close(done)
		select {
		case <-admission.Done():
			return
		case <-ctx.Done():
		}
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-admission.Done():
		case <-timer.C:
			cancel()
		}
	}()
	defer func() { cancel(); <-done; wg.Wait() }()
	limit, workers := renewalLabConcurrentStreams, renewalLabConcurrentStreams
	if wide {
		limit = authorityV3Stream64Slots
		workers = authorityV3Stream64AdmissionWorkers
	}
	admissionWorkers := make(chan struct{}, workers)
	active := make(chan struct{}, limit)
	admissionWorkers <- struct{}{}
	if wide {
		active <- struct{}{}
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer func() {
			<-admissionWorkers
			if wide {
				<-active
			}
		}()
		if window != nil {
			_ = forwardPinnedLocalApplicationWithAdmission(ctx, first, pin, origin, permit, extra, trace, func() { window.release(uint64(first.StreamID())) })
		} else {
			_ = forwardPinnedLocalApplicationWithAdmission(ctx, first, pin, origin, permit, extra, trace)
		}
	}()
	for {
		select {
		case admissionWorkers <- struct{}{}:
		case <-admission.Done():
			return admission.Err()
		}
		stream, err := conn.AcceptStream(admission)
		if err != nil {
			<-admissionWorkers
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-admissionWorkers }()
			defer stream.CancelRead(0)
			defer stream.Close()
			deadline, ok := ctx.Deadline()
			if !ok {
				stream.CancelWrite(0)
				return
			}
			if err := stream.SetDeadline(minTimeRenewal(deadline, time.Now().Add(2*time.Second))); err != nil {
				stream.CancelWrite(0)
				return
			}
			var prefix [64]byte
			if _, err := io.ReadFull(stream, prefix[:1]); err != nil || prefix[0] == 0 || prefix[0] > 63 {
				stream.CancelWrite(0)
				return
			}
			n := int(prefix[0]) + 1
			if _, err := io.ReadFull(stream, prefix[1:n]); err != nil {
				stream.CancelWrite(0)
				return
			}
			if wide {
				// Do not consume a valid slot unless a live application slot is
				// available. The rejection lane is itself bounded independently.
				select {
				case active <- struct{}{}:
					defer func() { <-active }()
				default:
					_, _ = stream.Write([]byte{1})
					return
				}
				if ctx.Err() != nil || !admit(pin.digest) {
					_, _ = stream.Write([]byte{1})
					return
				}
			}
			accepted := false
			if window != nil {
				accepted = window.consume(uint64(stream.StreamID()), prefix[:n])
				if accepted {
					defer window.release(uint64(stream.StreamID()))
				}
			} else {
				accepted = slots.admit(channel, uint64(stream.StreamID()), prefix[:n])
			}
			if !accepted || ctx.Err() != nil || !admit(pin.digest) {
				_, _ = stream.Write([]byte{1})
				return
			}
			if err := stream.SetDeadline(deadline); err != nil {
				stream.CancelWrite(0)
				return
			}
			if _, err := stream.Write([]byte{0}); err != nil {
				stream.CancelWrite(0)
				return
			}
			if window != nil {
				_ = forwardPinnedLocalApplicationWithAdmission(ctx, stream, pin, origin, permit, extra, trace, func() { window.release(uint64(stream.StreamID())) })
			} else {
				_ = forwardPinnedLocalApplicationWithAdmission(ctx, stream, pin, origin, permit, extra, trace)
			}
		}()
	}
}
