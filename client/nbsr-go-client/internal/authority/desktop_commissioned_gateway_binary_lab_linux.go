//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

type commissionedGatewayPins struct{ Receipt, TLS [32]byte }
type commissionedGatewayBootstrap struct {
	Profile        wirepeer.RoadmapAuthorityV3Profile
	Route          wirepeer.RoadmapCommissionedRouteScope
	Listen, Origin netip.AddrPort
	Pins           commissionedGatewayPins
	TraceIDs       []string // explicit bounded synthetic correlation only
}
type commissionedGatewayReady struct {
	Op, Profile, Endpoint string
	TLS                   []byte
	TLSHash               [32]byte
	Pins                  commissionedGatewayPins
	PID                   int
}
type commissionedGatewaySupervisorCommand struct {
	Profile, Op        string
	Seq                uint64
	Owner, Proof, Peer [32]byte
	Leaf, Wire         []byte
	Signed             *wirepeer.RoadmapCommissionedSignedRenewal
	Terminal           *wirepeer.RoadmapAuthorityV3Terminal
}
type commissionedGatewaySupervisorReply struct {
	Profile, Op string
	Seq         uint64
	Pin         [32]byte
	Revision    uint64
	Row         *wirepeer.RoadmapAuthorityV3Row
	Outcome     *wirepeer.RoadmapAuthorityV3Outcome
}

func readCommissionedGatewayValue(in *bufio.Reader, v any, max int) error {
	raw, e := in.ReadSlice('\n')
	if e != nil || len(raw) < 2 || len(raw) > max {
		return ErrInvalidAuthority
	}
	defer clear(raw)
	raw = raw[:len(raw)-1]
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
func readCommissionedGatewayBootstrap(in *bufio.Reader) (commissionedGatewayBootstrap, error) {
	var c commissionedGatewayBootstrap
	if e := readCommissionedGatewayValue(in, &c, commissionedSourceBootstrapMax); e != nil {
		return c, e
	}
	p := c.Profile
	if p.Version != wirepeer.RoadmapAuthorityV3CommissionedProfileName || p.OwnerCount < 1 || p.OwnerCount > 32 || c.Pins.Receipt == ([32]byte{}) || c.Pins.TLS == ([32]byte{}) || c.Pins.Receipt != p.Gateway || c.Pins.TLS == c.Pins.Receipt || c.Route.SourceOperator != p.SourceOperator || c.Route.Service != p.Service || !c.Listen.IsValid() || !c.Listen.Addr().Is4() || !c.Listen.Addr().IsLoopback() || (c.Listen.Port() != 0 && c.Listen.Port() < 1024) || !c.Origin.IsValid() || !c.Origin.Addr().Is4() || !c.Origin.Addr().IsLoopback() || c.Origin.Port() < 1024 || len(c.TraceIDs) > 64 {
		return c, ErrBindingMismatch
	}
	for _, pin := range [][32]byte{p.Operator, p.Issuer, p.Source, p.Anchor, p.Clock} {
		if c.Pins.TLS == pin {
			return c, ErrBindingMismatch
		}
	}
	seen := map[string]bool{}
	for _, id := range c.TraceIDs {
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 || hex.EncodeToString(b) != id || seen[id] {
			return c, ErrBindingMismatch
		}
		seen[id] = true
	}
	return c, nil
}

func ProvisionCommissionedGatewayLab(root string, out *os.File) error {
	if !commissionedFreshRoot(root, "") || !commissionedPipe(out) {
		return ErrStoragePathRejected
	}
	dir := filepath.Join(root, "keys")
	if e := CreateLocalOperatorDirectory(dir); e != nil {
		return e
	}
	receipt, e := NewDesktopLabProtectedKey(filepath.Join(dir, "gateway-receipt.key"))
	if e != nil {
		return e
	}
	tlsPin, e := NewDesktopLabProtectedKey(filepath.Join(dir, "tls.key"))
	if e != nil {
		return e
	}
	if receipt == tlsPin {
		return ErrBindingMismatch
	}
	return json.NewEncoder(out).Encode(commissionedGatewayPins{Receipt: receipt, TLS: tlsPin})
}

func commissionedGatewayCertificate(key ed25519.PrivateKey, name string) (tls.Certificate, error) {
	if len(key) != ed25519.PrivateKeySize || len(name) == 0 || len(name) > 128 {
		return tls.Certificate{}, ErrInvalidAuthority
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return tls.Certificate{}, e
	}
	if serial.Sign() == 0 {
		return tls.Certificate{}, ErrInvalidAuthority
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, DNSNames: []string{name}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(commissionedSourceLabDuration), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if e != nil {
		return tls.Certificate{}, e
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Trusted same-user lab supervisor supplies only public pins/route/roster,
// and forwards exact signed requests over inherited private pipes. The gateway
// never opens a source/issuer/operator private key or a mutable network admin API.
func RunCommissionedGatewayLab(ctx context.Context, root, profile string, superIn, superOut, srcIn, srcOut *os.File) (result error) {
	stage := "validate launch"
	defer func() {
		if result != nil {
			result = fmt.Errorf("gateway %s: %w", stage, result)
		}
	}()
	if ctx == nil || ctx.Err() != nil || profile != wirepeer.RoadmapAuthorityV3CommissionedProfileName || !commissionedFreshRoot(root, "keys") || !commissionedPipe(superIn) || !commissionedPipe(superOut) {
		return ErrInvalidAuthority
	}
	stage = "source pipe"
	ipc, e := newCommissionedGatewayIPC(srcIn, srcOut)
	if e != nil {
		return e
	}
	defer ipc.close()
	ctx, cancel := context.WithTimeout(ctx, commissionedSourceLabDuration)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { superIn.Close(); superOut.Close(); ipc.close() })
	defer stop()
	in := bufio.NewReaderSize(superIn, commissionedSourceBootstrapMax)
	stage = "bootstrap"
	c, e := readCommissionedGatewayBootstrap(in)
	if e != nil {
		return e
	}
	stage = "protected keys"
	keydir := filepath.Join(root, "keys")
	if commissionedPrivateDirectory(keydir) != nil {
		return ErrStoragePathRejected
	}
	keys, e := os.ReadDir(keydir)
	if e != nil || len(keys) != 2 || keys[0].Name() != "gateway-receipt.key" || keys[1].Name() != "tls.key" || !keys[0].Type().IsRegular() || !keys[1].Type().IsRegular() {
		return ErrStoragePathRejected
	}
	key, e := OpenDesktopLabProtectedKey(filepath.Join(keydir, "gateway-receipt.key"), c.Pins.Receipt)
	if e != nil {
		return e
	}
	defer clear(key)
	tlsKey, e := OpenDesktopLabProtectedKey(filepath.Join(keydir, "tls.key"), c.Pins.TLS)
	if e != nil {
		return e
	}
	defer clear(tlsKey)
	stage = "certificate"
	cert, e := commissionedGatewayCertificate(tlsKey, c.Route.DestinationEdge)
	if e != nil {
		return e
	}
	stage = "fresh state"
	state := filepath.Join(root, "authority-v3")
	if e = os.Mkdir(state, 0700); e != nil {
		return e
	}
	stage = "source commission"
	roster, e := ipc.call(ctx, commissionedGatewayCommand{Op: "commission", Profile: &c.Profile})
	if e != nil {
		return e
	}
	var trace func(*http.Request) (string, bool)
	if len(c.TraceIDs) > 0 {
		allowed := map[string]bool{}
		for _, id := range c.TraceIDs {
			allowed[id] = true
		}
		trace = func(r *http.Request) (string, bool) {
			id := r.Header.Get("X-NBSR-Lab-Request-ID")
			return id, allowed[id]
		}
	}
	hash := sha256.Sum256(cert.Certificate[0])
	stage = "verified runtime start"
	g, e := wirepeer.StartRoadmapCommissionedGateway(ctx, wirepeer.RoadmapCommissionedGatewayConfig{StateDirectory: state, Profile: c.Profile, Commission: *roster.Roster, Floor: *roster.Floor, GatewayKey: key, Route: c.Route, Listen: c.Listen, Origin: c.Origin, TLS: cert, TLSCertificateSHA256: hash, Trace: trace})
	if e != nil {
		return e
	}
	defer func() { result = errors.Join(result, g.Close()) }()
	stage = "ready"
	endpoint, e := g.Endpoint()
	if e != nil {
		return e
	}
	enc := json.NewEncoder(superOut)
	if e = enc.Encode(commissionedGatewayReady{Op: "gateway_ready", Profile: profile, Endpoint: endpoint.String(), TLS: cert.Certificate[0], TLSHash: hash, Pins: c.Pins, PID: os.Getpid()}); e != nil {
		return e
	}
	stage = "supervisor control"
	for seq := uint64(1); seq <= commissionedAdminMaxCommands; seq++ {
		var q commissionedGatewaySupervisorCommand
		if e = readCommissionedGatewayValue(in, &q, commissionedGatewayMaxLine); e != nil || q.Profile != profile || q.Seq != seq {
			return ErrBindingMismatch
		}
		r := commissionedGatewaySupervisorReply{Profile: profile, Seq: seq, Op: "rejected"}
		var zero [32]byte
		noBytes := len(q.Leaf) == 0 && len(q.Wire) == 0
		noSigned := q.Signed == nil && q.Terminal == nil
		noIDs := q.Owner == zero && q.Proof == zero && q.Peer == zero
		fatal := false
		switch q.Op {
		case "head":
			if q.Owner != zero && q.Proof == zero && q.Peer == zero && noBytes && noSigned {
				pin, rev, row, err := g.Head(q.Owner)
				if err == nil {
					r.Op = "head"
					r.Pin = pin
					r.Revision = rev
					r.Row = &row
				}
			}
		case "first":
			if q.Owner != zero && q.Proof != zero && q.Peer == zero && len(q.Leaf) > 0 && len(q.Leaf) <= 4096 && len(q.Wire) > 0 && len(q.Wire) <= 4096 && noSigned {
				d, err := ipc.call(ctx, commissionedGatewayCommand{Op: "deadline", Owner: q.Owner})
				if err == nil {
					pin, row, err := g.PrepareFirst(q.Owner, q.Proof, q.Leaf, q.Wire, d.Deadline)
					if err == nil {
						f, err := ipc.call(ctx, commissionedGatewayCommand{Op: "first", Pin: pin, Row: &row, Wire: q.Wire})
						if err == nil {
							if g.ApplyFirst(*f.First, *f.Floor, q.Leaf, q.Wire) != nil {
								fatal = true
							} else {
								r.Op = "first"
							}
						}
					}
				}
			}
		case "renew":
			if q.Owner == zero && q.Proof == zero && q.Peer != zero && len(q.Leaf) == 0 && len(q.Wire) > 0 && len(q.Wire) <= 4096 && q.Signed != nil && q.Terminal == nil {
				invoked := false
				outcome, err := g.Renew(ctx, q.Peer, *q.Signed, q.Wire, func(callCtx context.Context, dir string, p wirepeer.RoadmapAuthorityV3Profile, pin [32]byte, a wirepeer.RoadmapAuthorityV3Applied, d wirepeer.RoadmapAuthorityV3Decision) (wirepeer.RoadmapAuthorityV3Outcome, wirepeer.RoadmapACPRetentionFloorV2, error) {
					invoked = true
					v, err := ipc.call(callCtx, commissionedGatewayCommand{Op: "confirm", Pin: pin, Applied: &a, Decision: &d, Wire: q.Wire})
					if err != nil {
						return wirepeer.RoadmapAuthorityV3Outcome{}, wirepeer.RoadmapACPRetentionFloorV2{}, err
					}
					return *v.Outcome, *v.Floor, nil
				})
				if err == nil {
					r.Op = "renewed"
					r.Outcome = &outcome
				} else if invoked {
					fatal = true
				}
			}
		case "terminal":
			if noIDs && noBytes && q.Signed == nil && q.Terminal != nil {
				t := *q.Terminal
				if g.ValidateTerminal(t) == nil {
					if err := g.ApplyTerminal(t); err != nil {
						fatal = true
					} else {
						pin, _, _, err := g.Head(t.Body.Owner)
						if err != nil {
							fatal = true
						} else {
							_, err = ipc.call(ctx, commissionedGatewayCommand{Op: "terminal", Pin: pin, Terminal: &t, Owner: t.Body.Owner, Digest: t.Body.Current})
							if err != nil {
								fatal = true
							} else {
								r.Op = "terminal"
							}
						}
					}
				}
			}
		case "exit":
			if noIDs && noBytes && noSigned {
				if e = g.Close(); e != nil {
					return e
				}
				if _, e = ipc.call(ctx, commissionedGatewayCommand{Op: "exit"}); e != nil {
					return e
				}
				r.Op = "bye"
				return enc.Encode(r)
			}
		}
		clear(q.Wire)
		if fatal || ipc.closed.Load() || ctx.Err() != nil {
			return ErrBindingMismatch
		}
		if e = enc.Encode(r); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}
