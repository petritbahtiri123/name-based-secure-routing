//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"encoding/hex"
	"sort"
	"strconv"
	"time"
)

// The private admin worker command vocabulary; the HTTPS bridge must expose
// only submit and take to remote clients. No external operator transport here.
type splitMultiCommand struct {
	Op, Device, Code, Service, Capability, ApprovalFingerprint, TTLSeconds, Group string
	Pair                                                                          *splitPairWire
}
type splitMultiReply struct {
	splitPairMsg
	Device       string              `json:",omitempty"`
	Clients      []splitDeviceStatus `json:",omitempty"`
	GrantExpires int64               `json:",omitempty"`
	Group        string              `json:",omitempty"`
	Count        int                 `json:",omitempty"`
}

func splitMultiReplyOp(op string) splitMultiReply {
	return splitMultiReply{splitPairMsg: splitPairMsg{Op: op}}
}
func splitMultiCapabilityDigest(value string) ([32]byte, bool) {
	var digest [32]byte
	if len(value) != 64 {
		return digest, false
	}
	raw, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(raw) != value {
		return digest, false
	}
	copy(digest[:], raw)
	return digest, digest != ([32]byte{})
}
func (a *splitMultiAuthority) list(now time.Time, pending bool) []splitDeviceStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.expireLocked(now) {
		return nil
	}
	r := a.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	rows := make([]splitDeviceStatus, 0, r.capacity)
	for _, row := range r.rows {
		if !pending || row.state == "pending" {
			rows = append(rows, row.status())
		}
	}
	sort.Slice(rows, func(i, j int) bool { return splitMultiLabelOrder(rows[i].Label) < splitMultiLabelOrder(rows[j].Label) })
	return rows
}
func splitMultiTTL(value string) (time.Duration, bool) {
	if value == "" {
		return splitMultiMaxGrantTTL, true
	}
	n, err := strconv.ParseUint(value, 10, 16)
	if err != nil || n == 0 || n > uint64(splitMultiMaxGrantTTL/time.Second) || strconv.FormatUint(n, 10) != value {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

func (a *splitMultiAuthority) dispatch(now time.Time, msg splitMultiCommand) splitMultiReply {
	unavailable := splitMultiReplyOp("unavailable")
	rejected := splitMultiReplyOp("rejected")
	if (msg.Op != "approve" && msg.ApprovalFingerprint != "") || (msg.Op != "grant" && msg.Op != "grant_group" && msg.TTLSeconds != "") || (msg.Op != "assign_group" && msg.Op != "grant_group" && msg.Op != "revoke_group" && msg.Group != "") {
		return rejected
	}
	switch msg.Op {
	case "submit":
		cap, ok := splitMultiCapabilityDigest(msg.Capability)
		if !ok || msg.Pair == nil || msg.Device != "" || msg.Code != "" || msg.Service != "" {
			return unavailable
		}
		label, err := a.submit(now, *msg.Pair, cap)
		if err != nil {
			return unavailable
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "pending"}, Device: label}
	case "take":
		cap, ok := splitMultiCapabilityDigest(msg.Capability)
		if !ok || msg.Pair != nil || msg.Device == "" || msg.Code != "" || msg.Service != "" {
			return unavailable
		}
		grant, err := a.take(now, msg.Device, cap)
		if err != nil {
			return unavailable
		}
		return splitMultiReply{splitPairMsg: grant, Device: msg.Device}
	case "approve":
		fingerprint, verified := splitMultiCapabilityDigest(msg.ApprovalFingerprint)
		if !verified || msg.Device == "" || msg.Code == "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		if err := a.approve(now, msg.Device, msg.Code, fingerprint); err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "enrolled_no_access"}, Device: msg.Device}
	case "grant":
		if msg.Device == "" || msg.Code != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		ttl, ok := splitMultiTTL(msg.TTLSeconds)
		if !ok {
			return rejected
		}
		revision, expires, err := a.grantTTL(now, msg.Device, msg.Service, ttl)
		if err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "grant_applied", Service: msg.Service, Revision: revision, At: now.UTC()}, Device: msg.Device, GrantExpires: expires}
	case "revoke":
		if msg.Device == "" || msg.Code != "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		revision, err := a.revoke(now, msg.Device)
		if err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "revoked", Revision: revision, At: now.UTC()}, Device: msg.Device}
	case "assign_group":
		if msg.Device == "" || msg.Group == "" || msg.Code != "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		if err := a.assignGroup(now, msg.Device, msg.Group); err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "group_assigned"}, Device: msg.Device, Group: msg.Group}
	case "grant_group":
		if msg.Device != "" || msg.Group == "" || msg.Code != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		ttl, ok := splitMultiTTL(msg.TTLSeconds)
		if !ok {
			return rejected
		}
		revision, count, expires, err := a.grantGroup(now, msg.Group, msg.Service, ttl)
		if err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "group_grant_applied", Service: msg.Service, Revision: revision, At: now.UTC()}, Group: msg.Group, Count: count, GrantExpires: expires}
	case "revoke_group":
		if msg.Device != "" || msg.Group == "" || msg.Code != "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		revision, count, err := a.revokeGroup(now, msg.Group)
		if err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "group_revoked", Revision: revision, At: now.UTC()}, Group: msg.Group, Count: count}
	case "pending", "list", "status":
		if msg.Code != "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" || (msg.Op != "status" && msg.Device != "") {
			return unavailable
		}
		var rows []splitDeviceStatus
		if msg.Op == "status" && msg.Device != "" {
			rows = []splitDeviceStatus{a.status(now, msg.Device)}
		} else {
			rows = a.list(now, msg.Op == "pending")
		}
		if rows == nil {
			return unavailable
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "clients"}, Clients: rows}
	}
	return unavailable
}
