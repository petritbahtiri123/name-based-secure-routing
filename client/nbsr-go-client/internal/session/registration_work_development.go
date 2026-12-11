//go:build connector_development

package session

import (
	"errors"
	"math"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
)

var ErrDevelopmentRegistration = errors.New("development registration unavailable or binding changed")
var ErrDevelopmentCleanup = errors.New("development cleanup not confirmed")

// Explicitly supplied fixture observations, NOT a wire permit or cryptographic
// authority result. The native registration provider stays a separate verifier.
type DevelopmentRegistrationFixture struct {
	Session    [16]byte
	Generation uint64
	Service    [32]byte // registration service identity; not a Core service digest
	Expires    uint64
	Eligible   bool
}
type DevelopmentWorkPermissionFixture struct {
	// Explicit fixture mapping between different identity namespaces. No digest
	// cast or runtime authority is inferred from matching 32-byte lengths.
	RegisteredService                         [32]byte
	ServiceDigest                             corestate.ServiceDigest
	Profile                                   string
	Expires, RequestDeadline, CompletionGrace uint64
}

// Uses Manager's existing stream, pending-admission and credit ownership. There
// is no second quota ledger. Clocks with deadline support wake Poll at the next boundary.
type DevelopmentRegistrationWork struct {
	cancelTimer                         func()
	timerAt                             uint64
	revoked                             bool
	manager                             *Manager
	channel                             *channelEntry
	snapshot                            ServiceChannelSnapshot
	registration                        DevelopmentRegistrationFixture
	permission                          DevelopmentWorkPermissionFixture
	last, deadline                      uint64
	denied, failed, terminated, closing bool
}

func (manager *Manager) BindDevelopmentRegistration(snapshot ServiceChannelSnapshot, registration DevelopmentRegistrationFixture, permission DevelopmentWorkPermissionFixture) (*DevelopmentRegistrationWork, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	now := manager.clock.NowUnix()
	entry := manager.sessions[snapshot.Generation]
	if entry == nil || entry.channels[snapshot.Handle] == nil {
		return nil, ErrDevelopmentRegistration
	}
	channel := entry.channels[snapshot.Handle]
	// One service/registration owner per development manager. Retain the last
	// generation after cleanup, so a new SC cannot resurrect an old registration.
	if prior, ok := manager.registrationOwner.(*DevelopmentRegistrationWork); ok {
		if now < prior.last {
			prior.failed = true
		}
		if prior.currentLocked() || prior.registration.Service != registration.Service || registration.Generation <= prior.registration.Generation || registration.Session == prior.registration.Session || prior.failed || prior.revoked {
			return nil, ErrDevelopmentRegistration
		}
	}
	if channel.snapshot != snapshot || channel.registration != nil || len(channel.streams) != 0 || len(channel.pending) != 0 || channel.credits.current.used != 0 || channel.credits.draining != nil || channel.credits.pendingRefill != 0 ||
		registration.Service != permission.RegisteredService || permission.ServiceDigest != snapshot.ServiceDigest || registration.Service == ([32]byte{}) || registration.Session == ([16]byte{}) || registration.Generation == 0 || !registration.Eligible || registration.Expires <= now ||
		permission.Profile != "fixture-profile" || permission.Expires <= now || permission.RequestDeadline <= now || permission.CompletionGrace == 0 || permission.CompletionGrace > math.MaxUint64-registration.Expires {
		return nil, ErrDevelopmentRegistration
	}
	b := &DevelopmentRegistrationWork{manager: manager, channel: channel, snapshot: snapshot, registration: registration, permission: permission, last: now, deadline: min(permission.Expires, permission.RequestDeadline)}
	channel.registration = b
	manager.registrationOwner = b
	b.scheduleLocked(false)
	return b, nil
}

// Called with manager.mu held. Scheduling must not invoke the callback inline,
// and cancel must not wait for a running callback. Clock-only fixtures poll explicitly.
func (b *DevelopmentRegistrationWork) scheduleLocked(stop bool) {
	clock, ok := b.manager.clock.(interface{ AfterUnixFunc(uint64, func()) func() })
	if !ok {
		return
	}
	at := b.deadline
	if !b.denied {
		at = min(at, b.registration.Expires)
	}
	if b.cancelTimer != nil {
		if !stop && at == b.timerAt {
			return
		}
		b.cancelTimer()
		b.cancelTimer = nil
	}
	if stop {
		return
	}
	b.timerAt = at
	b.cancelTimer = clock.AfterUnixFunc(at, func() {
		b.manager.mu.Lock()
		if !b.currentLocked() || b.cancelTimer == nil || b.timerAt != at {
			b.manager.mu.Unlock()
			return
		}
		b.cancelTimer = nil
		b.manager.mu.Unlock()
		// Poll rechecks the owner and clock. Failed cleanup retains ownership.
		_ = b.poll(false)
	})
}
func (b *DevelopmentRegistrationWork) Registration() DevelopmentRegistrationFixture {
	return b.registration
}
func (b *DevelopmentRegistrationWork) currentLocked() bool {
	entry := b.manager.sessions[b.snapshot.Generation]
	return entry != nil && entry.channels[b.snapshot.Handle] == b.channel && b.channel.registration == b && b.channel.snapshot == b.snapshot
}
func (b *DevelopmentRegistrationWork) observe(now uint64) error {
	if now < b.last {
		b.failed = true
	}
	if b.failed {
		return ErrDevelopmentRegistration
	}
	b.last = now
	if now >= b.registration.Expires {
		b.denyAt(b.registration.Expires)
	}
	return nil
}
func (b *DevelopmentRegistrationWork) denyAt(at uint64) {
	b.denied = true
	b.deadline = min(b.deadline, at+b.permission.CompletionGrace)
}
func (b *DevelopmentRegistrationWork) admit(now uint64) error {
	if !b.currentLocked() || b.observe(now) != nil || b.denied || b.terminated || b.closing || now >= b.deadline {
		return ErrDevelopmentRegistration
	}
	return nil
}
func (b *DevelopmentRegistrationWork) DenyNewUse(expected DevelopmentRegistrationFixture, effective uint64) error {
	return b.withdraw(expected, effective, true)
}

// Temporary source unavailability withdraws admission but is not an authenticated
// revocation. Recovery still needs cleanup and a fresh verified-fixture owner.
func (b *DevelopmentRegistrationWork) WithdrawForSourceOutage(expected DevelopmentRegistrationFixture, effective uint64) error {
	return b.withdraw(expected, effective, false)
}
func (b *DevelopmentRegistrationWork) withdraw(expected DevelopmentRegistrationFixture, effective uint64, revoked bool) error {
	b.manager.mu.Lock()
	if !b.currentLocked() || expected != b.registration || effective > b.manager.clock.NowUnix() || effective > math.MaxUint64-b.permission.CompletionGrace {
		b.manager.mu.Unlock()
		return ErrDevelopmentRegistration
	}
	b.revoked = b.revoked || revoked
	b.denyAt(min(effective, b.registration.Expires))
	b.manager.mu.Unlock()
	return b.poll(false)
}
func (b *DevelopmentRegistrationWork) Terminate(expected DevelopmentRegistrationFixture) error {
	b.manager.mu.Lock()
	if !b.currentLocked() || expected != b.registration {
		b.manager.mu.Unlock()
		return ErrDevelopmentRegistration
	}
	b.terminated = true
	b.revoked = true
	b.denied = true
	b.manager.mu.Unlock()
	return b.poll(false)
}

// An explicit poll can retry retained cleanup. Timer and authority events only
// initiate closure, even when an earlier callback is already in flight.
func (b *DevelopmentRegistrationWork) Poll() error { return b.poll(true) }

func (b *DevelopmentRegistrationWork) poll(retry bool) error {
	m := b.manager
	// Application authority remains independent. Its own invalidity must still
	// cancel work even if registration itself has not expired.
	authorityErr := m.authority.Validate(authority.AuthorityGeneration(b.snapshot.AuthorityGeneration))
	m.mu.Lock()
	if !b.currentLocked() {
		m.mu.Unlock()
		return ErrDevelopmentRegistration
	}
	now := m.clock.NowUnix()
	clockErr := b.observe(now)
	if authorityErr != nil {
		b.terminated = true
	}
	stop := b.terminated || b.failed || now >= b.deadline
	b.scheduleLocked(stop)
	pending := make(map[uint64]CreditReservation)
	if b.denied || stop {
		for id, p := range b.channel.pending {
			p.cancel()
			if p.finished {
				pending[id] = p.credit
			}
		}
	}
	streams := make([]*ApplicationStream, 0)
	if stop {
		for _, s := range b.channel.streams {
			// Revoke all I/O before a pending or sibling Close can block.
			s.state.Store(uint32(ApplicationStreamFailed))
			streams = append(streams, s)
		}
	}
	m.mu.Unlock()
	for id, credit := range pending {
		m.abortApplicationAdmission(b.snapshot.Generation, b.snapshot.Handle, b.channel, id, credit)
	}
	var result error
	for _, s := range streams {
		if err := m.closeApplicationStream(s, retry); err != nil {
			result = ErrDevelopmentCleanup
		}
	}
	m.mu.Lock()
	if (b.denied || stop) && len(b.channel.pending) != 0 {
		result = ErrDevelopmentCleanup
	}
	m.mu.Unlock()
	if result != nil {
		return result
	}
	if clockErr != nil {
		return clockErr
	}
	return authorityErr
}

// Release is allowed only after exact work/credit ownership has drained. Explicit
// channel teardown instead uses closeChannel and confirms the whole channel.
func (b *DevelopmentRegistrationWork) Release() error {
	m := b.manager
	m.mu.Lock()
	if !b.currentLocked() {
		m.mu.Unlock()
		return ErrDevelopmentRegistration
	}
	if len(b.channel.streams) != 0 || len(b.channel.pending) != 0 || b.channel.credits.current.active != 0 || b.channel.credits.draining != nil {
		m.mu.Unlock()
		return ErrDevelopmentCleanup
	}
	m.mu.Unlock()
	return b.closeChannel()
}
func (b *DevelopmentRegistrationWork) closeChannel() error {
	m := b.manager
	m.mu.Lock()
	if !b.currentLocked() || b.closing {
		m.mu.Unlock()
		return ErrDevelopmentCleanup
	}
	b.terminated = true
	b.denied = true
	b.scheduleLocked(true) // Disarm before authority validation or wire cleanup can block.
	m.mu.Unlock()
	_ = b.Poll() // failed clock never prevents explicit cleanup
	m.mu.Lock()
	if !b.currentLocked() || b.closing || len(b.channel.streams) != 0 || len(b.channel.pending) != 0 {
		m.mu.Unlock()
		return ErrDevelopmentCleanup
	}
	b.closing = true
	m.mu.Unlock()
	err := b.channel.wire.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	b.closing = false
	if err != nil {
		return ErrDevelopmentCleanup
	}
	if !b.currentLocked() {
		return ErrDevelopmentCleanup
	}
	entry := m.sessions[b.snapshot.Generation]
	delete(entry.channels, b.snapshot.Handle)
	delete(entry.byWire, b.snapshot.ChannelID)
	m.channelBytes -= b.channel.accountedBytes
	return nil
}

// Private fixture IPC observation of the native verified NOR name/identity.
// This is not a remotely authenticated permit or an application grant.
type DevelopmentServiceNameFixture struct {
	Name    string
	Service [32]byte
	Digest  corestate.ServiceDigest
}

func (manager *Manager) BindDevelopmentNamedRegistration(snapshot ServiceChannelSnapshot, registration DevelopmentRegistrationFixture, mapping DevelopmentServiceNameFixture, permission DevelopmentWorkPermissionFixture) (*DevelopmentRegistrationWork, error) {
	name, err := resolution.CanonicalizePresentationName(mapping.Name)
	if err != nil || name.String() != mapping.Name || resolution.DigestCanonicalName(name) != mapping.Digest || mapping.Service != registration.Service || mapping.Digest != snapshot.ServiceDigest || permission.ServiceDigest != mapping.Digest || permission.RegisteredService != mapping.Service {
		return nil, ErrDevelopmentRegistration
	}
	return manager.BindDevelopmentRegistration(snapshot, registration, permission)
}
