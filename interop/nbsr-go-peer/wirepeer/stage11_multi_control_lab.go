//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"encoding/hex"
	"sort"
	"time"
)

// The private admin worker command vocabulary; the HTTPS bridge must expose
// only submit and take to remote clients. No external operator transport here.
type splitMultiCommand struct {
	Op, Device, Code, Service, Capability string
	Pair                                  *splitPairWire
}
type splitMultiReply struct {
	splitPairMsg
	Device  string              `json:",omitempty"`
	Clients []splitDeviceStatus `json:",omitempty"`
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
	sort.Slice(rows, func(i, j int) bool { return rows[i].Label < rows[j].Label })
	return rows
}
func (a *splitMultiAuthority) dispatch(now time.Time, msg splitMultiCommand) splitMultiReply {
	unavailable := splitMultiReplyOp("unavailable")
	rejected := splitMultiReplyOp("rejected")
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
		if msg.Device == "" || msg.Code == "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		if err := a.approve(now, msg.Device, msg.Code); err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "enrolled_no_access"}, Device: msg.Device}
	case "grant":
		if msg.Device == "" || msg.Code != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		revision, err := a.grant(now, msg.Device, msg.Service)
		if err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "grant_applied", Service: msg.Service, Revision: revision, At: now.UTC()}, Device: msg.Device}
	case "revoke":
		if msg.Device == "" || msg.Code != "" || msg.Service != "" || msg.Pair != nil || msg.Capability != "" {
			return rejected
		}
		revision, err := a.revoke(now, msg.Device)
		if err != nil {
			return rejected
		}
		return splitMultiReply{splitPairMsg: splitPairMsg{Op: "revoked", Revision: revision, At: now.UTC()}, Device: msg.Device}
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
