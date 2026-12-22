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
		if now.Unix() >= grant.binding.Expires {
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
func (a *splitMultiAuthority) approve(now time.Time, label, code string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) {
		return errLiveLab
	}
	return a.registry.approve(now, label, code)
}
func (a *splitMultiAuthority) status(now time.Time, label string) splitDeviceStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) {
		return splitDeviceStatus{Label: label, State: "unverified"}
	}
	return a.registry.status(now, label)
}

// applyLocked constructs a full signed candidate, retaining every unaffected binding
// byte-for-byte. Authority state is committed only after the gateway applied it.
// The gate operates on local in-memory state and its owned floor, never network I/O.
func (a *splitMultiAuthority) applyLocked(now time.Time, exclude string, addition *splitMultiAuthorization) error {
	labels := make([]string, 0, len(a.grants))
	for label := range a.grants {
		if label != exclude {
			labels = append(labels, label)
		}
	}
	sort.Strings(labels)
	routes := make([]liveBinding, 0, len(labels)+1)
	for _, label := range labels {
		routes = append(routes, a.grants[label].binding)
	}
	if addition != nil {
		routes = append(routes, addition.binding)
	}
	snapshot := liveSnapshot{Installation: a.registry.installation, Service: serviceName, Revision: a.revision + 1, Expires: now.Add(3 * time.Minute).Unix(), Routes: routes}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if err = a.gate.apply(snapshot, ed25519.Sign(a.operator, append([]byte(liveLabTag), raw...))); err != nil {
		return err
	}
	a.revision = snapshot.Revision
	return nil
}

func (a *splitMultiAuthority) grant(now time.Time, label, service string) (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) || service != serviceName {
		return 0, errLiveLab
	}
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	row := r.rows[label]
	if row == nil || row.state != "enrolled" || row.pair == nil {
		return 0, errLiveLab
	}
	cert, err := x509.ParseCertificate(row.pair.leaf)
	if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return 0, errLiveLab
	}
	expiry := min(now.Add(3*time.Minute).Unix(), cert.NotAfter.Unix())
	if expiry <= now.Unix() {
		return 0, errLiveLab
	}
	epoch := uint64(now.Unix())
	pin, wire, err := issueIngressWithFixtureSigner(epoch, row.pair.proof[:], uint64(expiry-now.Unix()), a.issuer)
	if err != nil {
		return 0, err
	}
	grant := &splitMultiAuthorization{binding: liveBinding{Leaf: append([]byte(nil), row.pair.leaf...), Proof: row.pair.proof, Digest: pin.digest, Expires: expiry}, wire: wire, epoch: epoch, at: now.UTC()}
	if err = a.applyLocked(now, "", grant); err != nil {
		clear(wire)
		return 0, err
	}
	grant.revision = a.revision
	a.grants[label] = grant
	row.state = "granted"
	row.pair = nil
	return a.revision, nil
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
