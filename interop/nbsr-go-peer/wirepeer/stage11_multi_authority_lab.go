//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// One private, disposable authority drives one shared live laboratory gate.
// Operator mutations and pickup are serialized; application I/O never uses this lock.
import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"regexp"
	"sort"
	"sync"
	"time"
)

type splitMultiAuthorization struct {
	binding         liveBinding
	wire            []byte
	epoch, revision uint64
	at              time.Time
}

type splitMultiAuthority struct {
	mu               sync.Mutex
	registry         *splitDeviceRegistry
	gate             *liveLabGate
	issuer, operator ed25519.PrivateKey
	revision         uint64
	grants           map[string]*splitMultiAuthorization
	capabilities     map[string][32]byte
	usedCapabilities map[[32]byte]bool
	renewal          *renewalLabState
	acpRenewal       *acpRenewalLab // explicit commissioned ACP fixture only
}

func newSplitMultiAuthority(now time.Time, installation [16]byte, capacity, pendingLimit int, floor string) (*splitMultiAuthority, error) {
	registry, err := newSplitDeviceRegistry(installation, capacity, pendingLimit)
	if err != nil {
		return nil, err
	}
	pub, operator, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	a := &splitMultiAuthority{registry: registry, gate: &liveLabGate{installation: installation, operator: pub, floor: floor, capacity: capacity}, issuer: issuer, operator: operator, grants: make(map[string]*splitMultiAuthorization, capacity), capabilities: make(map[string][32]byte, capacity), usedCapabilities: make(map[[32]byte]bool, capacity)}
	if err = a.applyLocked(now, "", nil); err != nil {
		return nil, err
	}
	return a, nil
}

// expireLocked preserves terminal identity tombstones but removes expired delivery state.
func (a *splitMultiAuthority) expireLocked(now time.Time) bool {
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.advanceLocked(now) {
		return false
	}
	for label, grant := range a.grants {
		deadline := grant.binding.Expires
		if a.acpRenewal != nil {
			if p := a.acpRenewal.pendingV2[label]; p != nil {
				deadline = min(deadline, p.deadline)
			}
		}
		if now.Unix() >= deadline {
			a.stopRenewalLocked(label)
			clear(grant.wire)
			delete(a.grants, label)
			delete(a.capabilities, label)
			row := r.rows[label]
			row.state = "expired"
			row.pair = nil
		}
	}
	// Abandoned, expired or exhausted pairing may not retain a usable pickup capability.
	for label := range a.capabilities {
		row := r.rows[label]
		if row.state == "expired" || row.state == "rejected" {
			delete(a.capabilities, label)
		}
	}
	return true
}

func (a *splitMultiAuthority) submit(now time.Time, q splitPairWire, capability [32]byte) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) || capability == ([32]byte{}) || a.usedCapabilities[capability] {
		return "", errLiveLab
	}
	label, err := a.registry.submit(now, q)
	if err != nil {
		return "", err
	}
	a.capabilities[label] = capability
	a.usedCapabilities[capability] = true
	return label, nil
}
func (a *splitMultiAuthority) approve(now time.Time, label, code string, fingerprint [32]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) {
		return errLiveLab
	}
	return a.registry.approve(now, label, code, fingerprint)
}
func (a *splitMultiAuthority) status(now time.Time, label string) splitDeviceStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) {
		return splitDeviceStatus{Label: label, State: "unverified"}
	}
	status := a.registry.status(now, label)
	if grant := a.grants[label]; status.State == "granted" && grant != nil {
		status.GrantExpires = grant.binding.Expires
		if a.acpRenewal != nil {
			if p := a.acpRenewal.pendingV2[label]; p != nil {
				status.GrantExpires = min(status.GrantExpires, p.deadline)
			}
		}
	}
	return status
}

// applyLocked constructs a full signed candidate, retaining every unaffected binding
// byte-for-byte. Authority state is committed only after the gateway applied it.
// The gate operates on local in-memory state and its owned floor, never network I/O.
func (a *splitMultiAuthority) applyLocked(now time.Time, exclude string, addition *splitMultiAuthorization) error {
	var additions []*splitMultiAuthorization
	if addition != nil {
		additions = append(additions, addition)
	}
	return a.applyChangeLocked(now, map[string]bool{exclude: true}, additions)
}

func (a *splitMultiAuthority) applyChangeLocked(now time.Time, excludes map[string]bool, additions []*splitMultiAuthorization) error {
	labels := make([]string, 0, len(a.grants))
	for label := range a.grants {
		if !excludes[label] {
			labels = append(labels, label)
		}
	}
	sort.Strings(labels)
	routes := make([]liveBinding, 0, len(labels)+len(additions))
	for _, label := range labels {
		routes = append(routes, a.grants[label].binding)
	}
	for _, addition := range additions {
		routes = append(routes, addition.binding)
	}
	snapshot := liveSnapshot{Installation: a.registry.installation, Service: a.gate.routeScope().service, Revision: a.revision + 1, Expires: now.Add(3 * time.Minute).Unix(), Routes: routes}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if err = a.gate.apply(snapshot, ed25519.Sign(a.operator, append([]byte(liveLabTag), raw...))); err != nil {
		if a.renewal != nil && a.gate.coldPoisoned() {
			// Authority lock is held; gate.apply has released its lock.
			// A poisoned durable update cannot leave renewable contexts
			// alive or permit a usable source successor acknowledgement.
			a.renewal.clockInvalid = true
			for label := range a.renewal.leases {
				a.stopRenewalLocked(label)
			}
			clear(a.renewal.entitlements)
			for label, grant := range a.grants {
				clear(grant.wire)
				delete(a.grants, label)
			}
			clear(a.capabilities)
			if a.acpRenewal != nil {
				for owner, c := range a.acpRenewal.candidates {
					clear(c.wire)
					delete(a.acpRenewal.candidates, owner)
				}
			}
		}
		return err
	}
	a.revision = snapshot.Revision
	return nil
}

const splitMultiMaxGrantTTL = 3 * time.Minute

func (a *splitMultiAuthority) grant(now time.Time, label, service string) (uint64, error) {
	revision, _, err := a.grantTTL(now, label, service, splitMultiMaxGrantTTL)
	return revision, err
}

func (a *splitMultiAuthority) grantTTL(now time.Time, label, service string, ttl time.Duration) (uint64, int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.renewal != nil {
		return 0, 0, errLiveLab
	}
	return a.grantTTLLocked(now, label, service, ttl)
}

func (a *splitMultiAuthority) grantTTLLocked(now time.Time, label, service string, ttl time.Duration) (uint64, int64, error) {
	if ttl < time.Second || ttl > splitMultiMaxGrantTTL || ttl%time.Second != 0 || !a.expireLocked(now) || service != serviceName {
		return 0, 0, errLiveLab
	}
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rows[label]
	if row == nil || row.state != "enrolled" || row.pair == nil {
		return 0, 0, errLiveLab
	}
	grant, err := a.buildGrantLocked(now, row, ttl)
	if err != nil {
		return 0, 0, err
	}
	if err = a.applyLocked(now, "", grant); err != nil {
		clear(grant.wire)
		return 0, 0, err
	}
	grant.revision = a.revision
	a.grants[label] = grant
	row.state = "granted"
	row.pair = nil
	return a.revision, grant.binding.Expires, nil
}

// buildGrantLocked creates a candidate only; the authoritative revision is
// committed after a complete signed snapshot is applied.
func (a *splitMultiAuthority) buildGrantLocked(now time.Time, row *splitDeviceRow, ttl time.Duration) (*splitMultiAuthorization, error) {
	cert, err := x509.ParseCertificate(row.pair.leaf)
	if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, errLiveLab
	}
	expiry := min(now.Add(ttl).Unix(), cert.NotAfter.Unix())
	if expiry <= now.Unix() {
		return nil, errLiveLab
	}
	epoch := uint64(now.Unix())
	pin, wire, err := issueIngressWithFixtureSigner(epoch, row.pair.proof[:], uint64(expiry-now.Unix()), a.issuer)
	if err != nil {
		return nil, err
	}
	return &splitMultiAuthorization{binding: liveBinding{Leaf: append([]byte(nil), row.pair.leaf...), Proof: row.pair.proof, Digest: pin.digest, Expires: expiry}, wire: wire, epoch: epoch, at: now.UTC()}, nil
}

var splitMultiGroupPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// One explicitly assigned group per enrolled device in this single-service lab.
// Group assignment alone never authorizes any application.
func (a *splitMultiAuthority) assignGroup(now time.Time, label, group string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !splitMultiGroupPattern.MatchString(group) || !a.expireLocked(now) {
		return errLiveLab
	}
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rows[label]
	if row == nil || row.state != "enrolled" || row.group == group {
		return errLiveLab
	}
	row.group = group
	return nil
}

func (a *splitMultiAuthority) grantGroup(now time.Time, group, service string, ttl time.Duration) (uint64, int, int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.renewal != nil || !splitMultiGroupPattern.MatchString(group) || service != serviceName || ttl < time.Second || ttl > splitMultiMaxGrantTTL || ttl%time.Second != 0 || !a.expireLocked(now) {
		return 0, 0, 0, errLiveLab
	}
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	labels := make([]string, 0, r.capacity)
	for label, row := range r.rows {
		if row.group == group && row.state == "enrolled" && row.pair != nil {
			labels = append(labels, label)
		}
	}
	if len(labels) == 0 {
		return 0, 0, 0, errLiveLab
	}
	sort.Strings(labels)
	grants := make([]*splitMultiAuthorization, 0, len(labels))
	committed := false
	defer func() {
		if !committed {
			for _, grant := range grants {
				clear(grant.wire)
			}
		}
	}()
	var expiry int64
	for _, label := range labels {
		grant, err := a.buildGrantLocked(now, r.rows[label], ttl)
		if err != nil {
			return 0, 0, 0, err
		}
		grants = append(grants, grant)
		if expiry == 0 || grant.binding.Expires < expiry {
			expiry = grant.binding.Expires
		}
	}
	if err := a.applyChangeLocked(now, nil, grants); err != nil {
		return 0, 0, 0, err
	}
	for i, label := range labels {
		grant := grants[i]
		grant.revision = a.revision
		a.grants[label] = grant
		row := r.rows[label]
		row.state = "granted"
		row.pair = nil
	}
	committed = true
	return a.revision, len(labels), expiry, nil
}

// The synthetic origin pulse is evidence after an actually applied revoke,
// not after an assumed number of individual policy revisions.
func (a *splitMultiAuthority) hasRevokedDevice() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, row := range r.rows {
		if row.state == "revoked" {
			return true
		}
	}
	return false
}

func (a *splitMultiAuthority) revokeGroup(now time.Time, group string) (uint64, int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !splitMultiGroupPattern.MatchString(group) || !a.expireLocked(now) {
		return 0, 0, errLiveLab
	}
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	excludes := make(map[string]bool)
	for label := range a.grants {
		if r.rows[label].group == group {
			excludes[label] = true
		}
	}
	if len(excludes) == 0 {
		return 0, 0, errLiveLab
	}
	if err := a.applyChangeLocked(now, excludes, nil); err != nil {
		return 0, 0, err
	}
	for label := range excludes {
		a.stopRenewalLocked(label)
		clear(a.grants[label].wire)
		delete(a.grants, label)
		delete(a.capabilities, label)
		row := r.rows[label]
		row.state = "revoked"
		row.pair = nil
	}
	return a.revision, len(excludes), nil
}

func (a *splitMultiAuthority) take(now time.Time, label string, capability [32]byte) (splitPairMsg, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) {
		return splitPairMsg{}, errLiveLab
	}
	expected, ok := a.capabilities[label]
	grant := a.grants[label]
	if !ok || subtle.ConstantTimeCompare(expected[:], capability[:]) != 1 || grant == nil || len(grant.wire) == 0 || !a.gate.permits(grant.binding.Digest) {
		return splitPairMsg{}, errLiveLab
	}
	result := splitPairMsg{Op: "grant", Service: serviceName, Grant: append([]byte(nil), grant.wire...), Epoch: grant.epoch, Revision: grant.revision, At: grant.at}
	clear(grant.wire)
	grant.wire = nil
	delete(a.capabilities, label)
	return result, nil
}

func (a *splitMultiAuthority) revoke(now time.Time, label string) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.revokeLocked(now, label)
}

func (a *splitMultiAuthority) revokeLocked(now time.Time, label string) (uint64, error) {
	if !a.expireLocked(now) {
		return 0, errLiveLab
	}
	grant := a.grants[label]
	if grant == nil {
		return 0, errLiveLab
	}
	if err := a.applyLocked(now, label, nil); err != nil {
		return 0, err
	}
	a.stopRenewalLocked(label)
	clear(grant.wire)
	delete(a.grants, label)
	delete(a.capabilities, label)
	a.registry.mu.Lock()
	row := a.registry.rows[label]
	row.state = "revoked"
	row.pair = nil
	a.registry.mu.Unlock()
	return a.revision, nil
}
