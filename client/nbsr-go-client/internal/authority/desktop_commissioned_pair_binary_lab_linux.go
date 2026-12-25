//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedPairFrame struct {
	Profile string
	Seq     uint64
	Op      string
	Body    json.RawMessage
}
type commissionedPairProvision struct {
	Source, Gateway               commissionedPinnedWorker
	SourceRoot, GatewayRoot, Role string
	Independent                   *commissionedPairIndependent `json:"Independent,omitempty"`
}
type commissionedPairIndependent struct {
	HolderRoot string `json:"HolderRoot,omitempty"`
	Worker     commissionedPinnedWorker
	Root       string
}
type commissionedPairCloseHeldReply struct {
	Reply     commissionedAdminReply
	HolderPin [32]byte
}
type commissionedPairPins struct {
	Source  commissionedSourcePins
	Gateway commissionedGatewayPins
}
type commissionedPairGatewayStart struct {
	Profile  wirepeer.RoadmapAuthorityV3Profile
	Route    wirepeer.RoadmapCommissionedRouteScope
	Origin   netip.AddrPort
	TraceIDs []string
}
type commissionedPairGatewayReady struct {
	Endpoint netip.AddrPort
	TLS      []byte
}

func readCommissionedPairFrame(in *bufio.Reader, seq uint64) (commissionedPairFrame, error) {
	var q commissionedPairFrame
	if e := readCommissionedGatewayValue(in, &q, commissionedSourceBootstrapMax); e != nil {
		return q, e
	}
	if q.Profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || q.Seq != seq || seq == 0 || seq > commissionedAdminMaxCommands || len(q.Body) == 0 {
		return q, ErrInvalidAuthority
	}
	switch q.Op {
	case "provision", "source", "source_live", "source_live_independent", "source_live_independent_held", "live_enrollment", "gateway", "admin", "live_admin", "control", "close", "close_live", "close_live_held":
	default:
		return q, ErrInvalidAuthority
	}
	return q, nil
}
func decodeCommissionedPairBody(raw json.RawMessage, v any) error {
	if json.Unmarshal(raw, v) != nil {
		return ErrInvalidAuthority
	}
	canon, e := json.Marshal(v)
	defer clear(canon)
	if e != nil || !bytes.Equal(canon, raw) {
		return ErrInvalidAuthority
	}
	return nil
}
func sendCommissionedPairFrame(out *os.File, q commissionedPairFrame, v any) error {
	body, e := json.Marshal(v)
	if e != nil {
		return e
	}
	defer clear(body)
	q.Body = body
	raw, e := json.Marshal(q)
	if e != nil || len(raw) >= commissionedSourceBootstrapMax {
		return ErrInvalidAuthority
	}
	raw = append(raw, '\n')
	defer clear(raw)
	if e = out.SetWriteDeadline(time.Now().Add(5 * time.Second)); e != nil {
		return e
	}
	n, e := out.Write(raw)
	if e == nil && n != len(raw) {
		return io.ErrShortWrite
	}
	return e
}

// Standalone same-user synthetic lab. Only the trusted local caller supplies
// public roster/config and externally pinned role executables. No network admin.
func RunCommissionedPairLab(ctx context.Context, profile string, in, out *os.File) error {
	if ctx == nil || ctx.Err() != nil || profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || !commissionedPipe(in) || !commissionedPipe(out) {
		return ErrInvalidAuthority
	}
	a, e := in.Stat()
	if e != nil {
		return e
	}
	b, e := out.Stat()
	if e != nil || os.SameFile(a, b) {
		return ErrInvalidAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, commissionedSourceLabDuration)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { commissionedCloseFiles(in, out) })
	defer stop()
	reader := bufio.NewReaderSize(in, commissionedSourceBootstrapMax)
	var pair *commissionedPairLauncher
	defer func() {
		if pair != nil {
			pair.Abort()
		}
	}()
	for seq := uint64(1); seq <= commissionedAdminMaxCommands; seq++ {
		q, e := readCommissionedPairFrame(reader, seq)
		if e != nil {
			return e
		}
		var payload any
		switch q.Op {
		case "provision":
			if seq != 1 {
				return ErrInvalidAuthority
			}
			var cfg commissionedPairProvision
			if e = decodeCommissionedPairBody(q.Body, &cfg); e != nil {
				return e
			}
			pair, e = newCommissionedPairLauncher(ctx, cfg.Source, cfg.Gateway, cfg.SourceRoot, cfg.GatewayRoot, cfg.Role)
			if e != nil {
				return e
			}
			if cfg.Independent != nil {
				if e = pair.configureIndependent(*cfg.Independent); e != nil {
					return e
				}
			}
			if e = pair.Provision(); e != nil {
				return e
			}
			context.AfterFunc(pair.ctx, func() {
				if !pair.closing.Load() {
					commissionedCloseFiles(in, out)
				}
			})
			payload = commissionedPairPins{Source: pair.sourcePins, Gateway: pair.gatewayPins}
		case "source":
			if seq != 2 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedSourceBootstrap
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			payload, e = pair.StartSource(c)
		case "source_live", "source_live_independent", "source_live_independent_held":
			if seq != 2 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedLiveSourceBootstrap
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			if (q.Op != "source_live") != (pair.independent != nil) || (q.Op == "source_live_independent_held") != (pair.independent != nil && pair.independent.HolderRoot != "") {
				return ErrBindingMismatch
			}
			payload, e = pair.StartLiveSource(c)
		case "live_enrollment":
			if seq < 3 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedLiveSourceControl
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			payload, e = pair.LiveEnrollment(c)
		case "gateway":
			if pair == nil || (!pair.liveMode && seq != 3) || (pair.liveMode && seq < 4) {
				return ErrInvalidAuthority
			}
			var c commissionedPairGatewayStart
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			var r commissionedPairGatewayReady
			r.Endpoint, r.TLS, e = pair.LaunchGateway(ctx, c.Profile, c.Route, c.Origin, c.TraceIDs)
			payload = r
		case "admin":
			if seq < 4 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedAdminCommand
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			payload, e = pair.Admin(c)
		case "live_admin":
			if seq < 4 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedActiveAdminFrame
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			payload, e = pair.LiveAdmin(c)
		case "control":
			if seq < 4 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedGatewaySupervisorCommand
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			want := map[string]string{"head": "head", "first": "first", "renew": "renewed", "terminal": "terminal"}[c.Op]
			if want == "" {
				return ErrInvalidAuthority
			}
			var r commissionedGatewaySupervisorReply
			r, e = pair.Gateway(c, want)
			if e != nil && r.Op == "rejected" && pair.ctx.Err() == nil {
				e = nil
			}
			payload = r
		case "close_live", "close_live_held":
			if seq < 4 || pair == nil {
				return ErrInvalidAuthority
			}
			var c commissionedActiveAdminFrame
			if e = decodeCommissionedPairBody(q.Body, &c); e != nil {
				return e
			}
			var r commissionedAdminReply
			held := pair.independent != nil && pair.independent.HolderRoot != ""
			if (q.Op == "close_live_held") != held {
				return ErrBindingMismatch
			}
			r, e = pair.CloseLive(c)
			if e != nil {
				return e
			}
			if held {
				h := commissionedPairCloseHeldReply{Reply: r}
				if r.Op == "bye" {
					if pair.retention == nil || pair.retention.holder == nil || pair.retention.holderPin == ([32]byte{}) {
						return ErrBindingMismatch
					}
					h.HolderPin = pair.retention.holderPin
					if got, e := pair.retention.holder.load(ctx, h.HolderPin); e != nil || got != pair.retention.head {
						return ErrFloorInvalid
					}
					return sendCommissionedPairFrame(out, q, h)
				}
				payload = h
			} else {
				if r.Op == "bye" {
					return sendCommissionedPairFrame(out, q, r)
				}
				payload = r
			}
		case "close":
			if seq < 4 || pair == nil || !bytes.Equal(q.Body, []byte("{}")) {
				return ErrInvalidAuthority
			}
			if e = pair.Close(); e != nil {
				return e
			}
			return sendCommissionedPairFrame(out, q, struct{}{})
		}
		clear(q.Body)
		if e != nil {
			return e
		}
		if e = sendCommissionedPairFrame(out, q, payload); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}
