//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

// Bounded per-installation state for the opt-in multi-device laboratory only.
// Labels are operator handles; a verified certificate and proof key own a row.

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"
)

const splitMultiMaxDevices = 32

// Stable numeric ordering preserves legacy handles B-Q and extends with D017-D032.
func splitMultiLabelOrder(label string) int {
	if len(label) == 1 && label[0] >= 'B' && label[0] <= 'Q' {
		return int(label[0] - 'A')
	}
	if len(label) == 4 && label[0] == 'D' {
		n, _ := strconv.Atoi(label[1:])
		if n >= 17 && n <= splitMultiMaxDevices {
			return n
		}
	}
	return 0
}

type splitDeviceStatus struct {
	Label           string
	Fingerprint     string
	State           string
	FullFingerprint string `json:",omitempty"`
	GrantExpires    int64  `json:",omitempty"`
	Group           string `json:",omitempty"`
}

type splitDeviceRow struct {
	label       string
	fingerprint [32]byte
	state       string
	group       string
	pair        *liveLabPairing
}

type splitDeviceRegistry struct {
	mu                     sync.Mutex
	installation           [16]byte
	capacity, pendingLimit int
	rows                   map[string]*splitDeviceRow
	leaves                 map[[32]byte]bool
	proofs                 map[[32]byte]bool
	last                   time.Time
}

func newSplitDeviceRegistry(installation [16]byte, capacity, pendingLimit int) (*splitDeviceRegistry, error) {
	if installation == ([16]byte{}) || capacity < 2 || capacity > splitMultiMaxDevices || pendingLimit < 2 || pendingLimit > capacity {
		return nil, errLiveLab
	}
	return &splitDeviceRegistry{installation: installation, capacity: capacity, pendingLimit: pendingLimit,
		rows: make(map[string]*splitDeviceRow, capacity), leaves: make(map[[32]byte]bool, capacity),
		proofs: make(map[[32]byte]bool, capacity)}, nil
}

// advanceLocked expires pending requests irreversibly and rejects clock rollback.
// Terminal rows are bounded tombstones until the disposable installation ends.
func (r *splitDeviceRegistry) advanceLocked(now time.Time) bool {
	if now.IsZero() || now.Before(r.last) {
		return false
	}
	r.last = now
	for _, row := range r.rows {
		if row.state == "pending" && !row.pair.pending(now) {
			row.state = "expired"
			if row.pair.failed >= 3 {
				row.state = "rejected"
			}
			row.pair = nil
		}
	}
	return true
}

func (r *splitDeviceRegistry) submit(now time.Time, q splitPairWire) (string, error) {
	// Own the verified bytes; caller buffers must not change retained identity.
	if len(q.Leaf) == 0 || len(q.Leaf) > 4096 || len(q.Signature) != 64 {
		return "", errLiveLab
	}
	q.Leaf = append([]byte(nil), q.Leaf...)
	q.Signature = append([]byte(nil), q.Signature...)
	pair, err := acceptSplitPair(now, r.installation, q)
	if err != nil {
		return "", err
	}
	cert, err := x509.ParseCertificate(pair.leaf)
	if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return "", errLiveLab
	}
	fingerprint := sha256.Sum256(pair.leaf)
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.advanceLocked(now) || len(r.rows) >= r.capacity || r.leaves[fingerprint] || r.proofs[pair.proof] {
		return "", errLiveLab
	}
	pending := 0
	for _, row := range r.rows {
		if row.state == "pending" {
			pending++
		}
	}
	if pending >= r.pendingLimit {
		return "", errLiveLab
	}
	// A label is never reused within this bounded installation. Identity lookup
	// and uniqueness are determined by verified leaf/proof material, not label.
	index := len(r.rows) + 1
	label := fmt.Sprintf("D%03d", index)
	if index <= 16 {
		label = string(rune('A' + index))
	}
	r.rows[label] = &splitDeviceRow{label: label, fingerprint: fingerprint, state: "pending", pair: pair}
	r.leaves[fingerprint], r.proofs[pair.proof] = true, true
	return label, nil
}

func (r *splitDeviceRegistry) approve(now time.Time, label, code string, fingerprint [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.advanceLocked(now) {
		return errLiveLab
	}
	row := r.rows[label]
	if row == nil || row.state != "pending" || subtle.ConstantTimeCompare(row.fingerprint[:], fingerprint[:]) != 1 {
		return errLiveLab
	}
	if !row.pair.approve(now, r.installation, code) {
		r.advanceLocked(now)
		return errLiveLab
	}
	row.state = "enrolled"
	row.pair.signature = nil
	row.pair.challenge = [16]byte{}
	return nil
}

func (row *splitDeviceRow) status() splitDeviceStatus {
	return splitDeviceStatus{Label: row.label, Fingerprint: hex.EncodeToString(row.fingerprint[:8]), State: row.state, Group: row.group}
}

func (r *splitDeviceRegistry) status(now time.Time, label string) splitDeviceStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.advanceLocked(now) {
		return splitDeviceStatus{Label: label, State: "unverified"}
	}
	if row := r.rows[label]; row != nil {
		status := row.status()
		if row.state == "pending" {
			status.FullFingerprint = hex.EncodeToString(row.fingerprint[:])
		}
		return status
	}
	return splitDeviceStatus{Label: label, State: "absent"}
}

func (r *splitDeviceRegistry) pending(now time.Time) []splitDeviceStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.advanceLocked(now) {
		return nil
	}
	statuses := make([]splitDeviceStatus, 0, r.pendingLimit)
	for _, row := range r.rows {
		if row.state == "pending" {
			statuses = append(statuses, row.status())
		}
	}
	sort.Slice(statuses, func(i, j int) bool {
		return splitMultiLabelOrder(statuses[i].Label) < splitMultiLabelOrder(statuses[j].Label)
	})
	return statuses
}
