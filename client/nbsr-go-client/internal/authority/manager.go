package authority

import (
	"reflect"
	"sync"
)

type cachedAuthority struct{}

// Manager owns bounded, transport-neutral authority bookkeeping. Provider
// candidates cross into usable local state only through Verifier and a sealed
// VerifiedCheckpoint; provider calls never run while Manager.mu is held.
type Manager struct {
	mu sync.RWMutex

	limits             Limits
	clock              Clock
	provider           AuthorityProvider
	verifier           *Verifier
	checkpointVerifier CheckpointEvidenceVerifier
	floorStore         GenerationFloorStore
	observer           Observer

	cache           map[AuthorityKey]*cacheEntry
	grants          map[RouteGrantDigest]*cacheEntry
	tombstones      map[RouteGrantDigest]tombstone
	reserved        map[uint64]*cacheEntry
	cacheBytes      uint64
	nextReservation uint64
	pending         map[pendingKey]*pendingCall
	pendingBytes    uint64
	requests        map[requestKey]*requestRecord
	requestBytes    uint64

	runtimeFreshness FreshnessRequest
	checkpoint       VerifiedCheckpoint
	generation       AuthorityGeneration
	hasCheckpoint    bool
	freshnessExpired bool
	closed           bool
}

func NewManager(limits Limits, clock Clock, provider AuthorityProvider, verifier *Verifier, checkpointVerifier CheckpointEvidenceVerifier, floorStore GenerationFloorStore, observer Observer) (*Manager, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if isNilDependency(clock) || isNilDependency(provider) || verifier == nil || isNilDependency(checkpointVerifier) || isNilDependency(floorStore) || isNilDependency(observer) {
		return nil, &AuthorityError{Code: CodeInvalidAuthority, Resource: "manager dependency"}
	}
	return &Manager{
		limits:             limits,
		clock:              clock,
		provider:           provider,
		verifier:           verifier,
		checkpointVerifier: checkpointVerifier,
		floorStore:         floorStore,
		observer:           observer,
		cache:              make(map[AuthorityKey]*cacheEntry),
		grants:             make(map[RouteGrantDigest]*cacheEntry),
		tombstones:         make(map[RouteGrantDigest]tombstone),
		reserved:           make(map[uint64]*cacheEntry),
		pending:            make(map[pendingKey]*pendingCall),
		requests:           make(map[requestKey]*requestRecord),
	}, nil
}

func isNilDependency(dependency any) bool {
	if dependency == nil {
		return true
	}
	value := reflect.ValueOf(dependency)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

func (m *Manager) mutate(change func() ([]Event, error)) error {
	m.mu.Lock()
	events, err := change()
	m.mu.Unlock()
	m.notify(events)
	return err
}

func (m *Manager) notify(events []Event) {
	for _, event := range events {
		m.observer.Observe(event)
	}
}
