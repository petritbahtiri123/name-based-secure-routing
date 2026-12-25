//go:build (linux || windows) && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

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
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/identity"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

const HeldClientLabProfile = "held-client-control-lab-v1"
const heldClientMaxFrame = 65536

type heldClientFrame struct {
	Seq  uint64
	Op   string
	Body json.RawMessage
}
type heldClientProvision struct{ SourceOperator, Profile string }
type heldClientPublic struct {
	Key    identity.KeyRef
	Public [32]byte
	Proof  [32]byte
}
type heldClientPairConfig struct {
	Endpoint                                   string
	TLS                                        []byte
	TLSKey, ACPKey, EnrollmentKey, RouteIssuer [32]byte
	ClientCAs                                  [][]byte
	Device                                     identity.DeviceIdentity
	Route                                      AcquireRequest
	RouteKID                                   []byte
}
type heldClientActiveConfig struct {
	Endpoint          string
	TLS               []byte
	ResultKey, Issuer [32]byte
}
type heldClientOpen struct {
	Gateway wirepeer.HeldLabApplicationConfig
	Trace   string
}
type heldClientReply struct {
	Seq     uint64
	State   string
	Public  *heldClientPublic
	Pending *DesktopLabPending
	Device  *identity.DeviceIdentity
	Stream  *wirepeer.HeldLabStreamIdentity `json:",omitempty"`
	Marker  string                          `json:",omitempty"`
}

func heldClientCanonical(raw []byte, v any) error {
	if json.Unmarshal(raw, v) != nil {
		return ErrInvalidAuthority
	}
	canon, e := json.Marshal(v)
	if e != nil || !bytes.Equal(canon, raw) {
		return ErrInvalidAuthority
	}
	return nil
}
func readHeldClientFrame(in *bufio.Reader, seq uint64) (heldClientFrame, error) {
	var f heldClientFrame
	raw, e := in.ReadSlice('\n')
	if e != nil || len(raw) < 2 || len(raw) >= heldClientMaxFrame {
		return f, ErrInvalidAuthority
	}
	if e = heldClientCanonical(raw[:len(raw)-1], &f); e != nil || seq == 0 || seq > 256 || f.Seq != seq || len(f.Body) == 0 {
		return f, ErrInvalidAuthority
	}
	switch f.Op {
	case "provision", "pair", "complete", "bind", "check", "quit", "app_open", "app_read", "app_deny", "app_fresh_deny", "app_additional":
	default:
		return f, ErrInvalidAuthority
	}
	return f, nil
}

type heldClientIDs struct{}

func (heldClientIDs) NewRequestID() (r RequestID, e error) { _, e = rand.Read(r[:]); return }

type heldClientNoFreshness struct{}

func (heldClientNoFreshness) VerifyFreshnessEvidence(context.Context, ProviderFreshness, FreshnessRequest, uint64) (CheckpointClaims, error) {
	return CheckpointClaims{}, ErrPolicyDenied
}

func heldClientTLS(endpoint string, der []byte, pin [32]byte) (*tls.Config, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return nil, ErrBindingMismatch
	}
	ap, e := netip.ParseAddrPort(u.Host)
	if e != nil || !ap.Addr().Is4() || !ap.Addr().IsLoopback() || ap.Port() < 1024 {
		return nil, ErrBindingMismatch
	}
	if pin == ([32]byte{}) || len(der) == 0 || len(der) > 4096 {
		return nil, ErrBindingMismatch
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		return nil, e
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	now := time.Now()
	if !ok || !bytes.Equal(pub, pin[:]) || cert.VerifyHostname("localhost") != nil || !now.After(cert.NotBefore) || !now.Before(cert.NotAfter) || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, ErrBindingMismatch
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}, nil
}

// The exact parent-supplied public commissioning is scoped to localhost.
// No device is enrolled merely from a label. No operator command, signing
// oracle, raw grant, token or application TCP connection is exposed here.
func validateHeldClientPair(p heldClientProvision, id *DesktopLabSoftwareIdentity, c heldClientPairConfig) (HTTPRuntimeConfig, *x509.CertPool, error) {
	var zero HTTPRuntimeConfig
	if id == nil || c.Device.SourceOperatorID != p.SourceOperator || c.Device.SigningKey != id.Signer.KeyRef() || c.Device.CredentialGeneration != c.Device.SigningKey.Generation || validateEnrollmentDeviceIdentity(c.Device) != nil || c.Route.Device != (identity.DeviceIdentity{}) || c.Route.Key.DeviceID != ([32]byte{}) || c.Route.Key.DeviceGeneration != 0 || c.Route.Key.SourceOperator != p.SourceOperator || c.Route.Key.Profile != p.Profile || len(c.RouteKID) == 0 || len(c.RouteKID) > 64 || len(c.ClientCAs) == 0 || len(c.ClientCAs) > 32 {
		return zero, nil, ErrBindingMismatch
	}
	seen := map[[32]byte]bool{}
	for _, k := range [][32]byte{c.TLSKey, c.ACPKey, c.EnrollmentKey, c.RouteIssuer, id.Signer.KeyRef().Thumbprint} {
		if k == ([32]byte{}) || seen[k] {
			return zero, nil, ErrBindingMismatch
		}
		seen[k] = true
	}
	tlsCfg, e := heldClientTLS(c.Endpoint, c.TLS, c.TLSKey)
	if e != nil {
		return zero, nil, e
	}
	ca := x509.NewCertPool()
	now := time.Now()
	for _, der := range c.ClientCAs {
		if len(der) == 0 || len(der) > 4096 {
			return zero, nil, ErrBindingMismatch
		}
		x, e := x509.ParseCertificate(der)
		if e != nil {
			return zero, nil, e
		}
		k, ok := x.PublicKey.(ed25519.PublicKey)
		if !ok || len(k) != 32 || seen[[32]byte(k)] || !x.IsCA || !x.BasicConstraintsValid || x.KeyUsage&x509.KeyUsageCertSign == 0 || now.Before(x.NotBefore) || now.After(x.NotAfter) || x.CheckSignature(x.SignatureAlgorithm, x.RawTBSCertificate, x.Signature) != nil {
			return zero, nil, ErrBindingMismatch
		}
		seen[[32]byte(k)] = true
		ca.AddCert(x)
	}
	clock := func() uint64 { return uint64(time.Now().Unix()) }
	at := clock()
	ap, e := ACPResultSigningPurpose()
	if e != nil {
		return zero, nil, e
	}
	ep, e := EnrollmentResultSigningPurpose()
	if e != nil {
		return zero, nil, e
	}
	rec := func(k [32]byte, purpose uint16) IssuerRecord {
		kid := sha256.Sum256(k[:])
		return IssuerRecord{KID: kid[:], PublicKey: k, Purpose: purpose, SourceOperator: p.SourceOperator, Profile: p.Profile, Generation: 1, NotBefore: at - 1, ExpiresAt: at + 600}
	}
	ir, e := NewStaticIssuerResolver([]IssuerRecord{rec(c.ACPKey, ap), rec(c.EnrollmentKey, ep)})
	if e != nil {
		return zero, nil, e
	}
	return HTTPRuntimeConfig{Provider: HTTPProviderConfig{Endpoint: c.Endpoint, TLSConfig: tlsCfg, SourceOperator: p.SourceOperator, Profile: p.Profile, Signer: id.Signer, ResultIssuers: ir, RequestIDs: heldClientIDs{}, Options: HTTPProviderOptions{MaxAttempts: 1}, NowUnix: clock}, EnrollmentIssuers: ir, EnrollmentStore: id.Store, Floors: NewMemoryGenerationFloorStore(1024), Checkpoints: heldClientNoFreshness{}, Observer: noopObserver{}}, ca, nil
}

func RunHeldClientLab(ctx context.Context, root, profile string, in, out *os.File) error {
	return runHeldClientLab(ctx, root, profile, in, out, nil)
}

// The application role requires separately inherited trusted admission pipes;
// a normal desktop launch cannot opt in from a GUI message.
func RunHeldClientApplicationLab(ctx context.Context, root, profile string, in, out, admitIn, admitOut *os.File) error {
	a, e := newHeldClientAdmission(in, out, admitIn, admitOut)
	if e != nil {
		return e
	}
	defer a.close()
	return runHeldClientLab(ctx, root, profile, in, out, a)
}

func runHeldClientLab(ctx context.Context, root, profile string, in, out *os.File, admission *heldClientAdmission) error {
	if ctx == nil || ctx.Err() != nil || profile != HeldClientLabProfile || !filepath.IsAbs(root) || filepath.Clean(root) != root || validateLocalOperatorDirectory(root) != nil || in == nil || out == nil {
		return ErrInvalidAuthority
	}
	if !distinctHeldClientPipes(in, out) {
		return ErrInvalidAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { in.Close(); out.Close() })
	defer stop()
	reader := bufio.NewReaderSize(in, heldClientMaxFrame)
	enc := json.NewEncoder(out)
	var p heldClientProvision
	var id *DesktopLabSoftwareIdentity
	var public heldClientPublic
	var proofPrivate ed25519.PrivateKey
	defer func() { clear(proofPrivate) }()
	var pair heldClientPairConfig
	var providerCfg HTTPProviderConfig
	var controller *DesktopLabController
	var provider *HTTPProvider
	var device identity.DeviceIdentity
	var app *wirepeer.HeldLabApplication
	revoked := false
	defer func() {
		if app != nil {
			app.Close()
		}
	}()
	defer func() {
		if controller != nil {
			controller.Close()
		}
		if provider != nil {
			provider.Close()
		}
	}()
	paired, bound := false, false
	for seq := uint64(1); seq <= 256; seq++ {
		f, e := readHeldClientFrame(reader, seq)
		if e != nil {
			return e
		}
		r := heldClientReply{Seq: seq, State: "unverified"}
		call, done := context.WithTimeout(ctx, 90*time.Second)
		switch f.Op {
		case "provision":
			if seq != 1 || heldClientCanonical(f.Body, &p) != nil || !validTextID(p.SourceOperator) || !validTextID(p.Profile) {
				done()
				return ErrInvalidAuthority
			}
			id, e = ProvisionDesktopLabSoftwareIdentity(call, filepath.Join(root, "identity"), p.SourceOperator, p.Profile)
			if e != nil {
				done()
				return e
			}
			k, e := id.Signer.PublicKey(call)
			if e != nil || len(k) != 32 {
				done()
				return ErrBindingMismatch
			}
			proof, private, e := ed25519.GenerateKey(rand.Reader)
			proofPrivate = private
			if e != nil {
				done()
				return e
			}
			public = heldClientPublic{Key: id.Signer.KeyRef(), Public: [32]byte(k), Proof: [32]byte(proof)}
			r.State = "not_enrolled"
			r.Public = &public
		case "pair":
			if id == nil || paired || controller != nil || heldClientCanonical(f.Body, &pair) != nil {
				done()
				return ErrInvalidAuthority
			}
			cfg, ca, e := validateHeldClientPair(p, id, pair)
			if e != nil {
				done()
				return e
			}
			providerCfg = cfg.Provider
			controller, e = NewDesktopLabController(cfg, ca)
			if e != nil {
				done()
				return e
			}
			result, e := controller.RequestAccess(call)
			if e != nil {
				done()
				return e
			}
			paired = true
			r.Pending = &result
			r.State = "pending"
		case "complete":
			if controller == nil || !paired || device != (identity.DeviceIdentity{}) || !bytes.Equal(f.Body, []byte("{}")) {
				done()
				return ErrInvalidAuthority
			}
			rt, d, e := controller.CompleteEnrollment(call)
			if errors.Is(e, ErrBootstrapUnauthorized) {
				r.State = "pending"
				break
			}
			if e != nil || rt == nil || d != pair.Device || rt.Ready() {
				if rt != nil {
					rt.Close()
				}
				done()
				return ErrBindingMismatch
			}
			if e = rt.Close(); e != nil {
				done()
				return e
			}
			controller.Close()
			controller = nil
			identityNow := providerCfg.NowUnix()
			reopened, e := OpenDesktopLabSoftwareIdentity(call, filepath.Join(root, "identity"), p.SourceOperator, p.Profile, identityNow)
			if e != nil || reopened.Signer.KeyRef() != public.Key {
				done()
				return ErrBindingMismatch
			}
			id = reopened
			device = d
			r.Device = &device
			r.State = "enrolled_no_access"
		case "bind":
			var current heldClientActiveConfig
			if device == (identity.DeviceIdentity{}) || bound || heldClientCanonical(f.Body, &current) != nil || bytes.Equal(current.TLS, pair.TLS) || current.ResultKey != pair.ACPKey || current.Issuer != pair.RouteIssuer {
				done()
				return ErrInvalidAuthority
			}
			tlsCfg, e := heldClientTLS(current.Endpoint, current.TLS, pair.TLSKey)
			if e != nil {
				done()
				return e
			}
			cfg := providerCfg
			cfg.Endpoint = current.Endpoint
			cfg.TLSConfig = tlsCfg
			cfg.Signer = id.Signer
			provider, e = NewHTTPProvider(cfg)
			if e != nil {
				done()
				return e
			}
			bound = true
			r.State = "enrolled_no_access"
		case "check", "app_open":
			opening := f.Op == "app_open"
			var op heldClientOpen
			if opening {
				if admission == nil || app != nil || !bound || heldClientCanonical(f.Body, &op) != nil {
					done()
					return ErrInvalidAuthority
				}
				s, i := op.Gateway.Route, pair.Route.Intent
				if s.SourceOperator != i.SourceOperator || s.SourceEdge != i.SourceEdge || s.DestinationOperator != i.TargetOperator || len(i.TargetEdges) != 1 || s.DestinationEdge != i.TargetEdges[0] || s.Service != i.ServiceIdentity || s.Port != uint64(i.Port) || !bytes.Equal([]byte(s.IssuerKID), pair.RouteKID) {
					done()
					return ErrBindingMismatch
				}
			} else if !bytes.Equal(f.Body, []byte("{}")) {
				done()
				return ErrInvalidAuthority
			}
			if id == nil {
				done()
				return ErrNotReady
			}
			if !opening && app != nil && !revoked {
				break
			}
			if !bound {
				if !paired {
					r.State = "not_enrolled"
				} else if device == (identity.DeviceIdentity{}) {
					r.State = "pending"
				} else {
					r.State = "enrolled_no_access"
				}
				break
			}
			req := cloneACPServerAcquire(pair.Route)
			req.Device = device
			req.Key.DeviceID = device.ID
			req.Key.DeviceGeneration = device.CredentialGeneration
			req.Key.ProofThumbprint = sha256.Sum256(public.Proof[:])
			req.DeadlineUnix = providerCfg.NowUnix() + 30
			req.Intent.ExpiresAt = providerCfg.NowUnix() + 20
			if opening {
				req.Intent.ExpiresAt = providerCfg.NowUnix() + 60
			}
			if _, e = rand.Read(req.RequestID[:]); e != nil {
				done()
				return e
			}
			grant, e := provider.Acquire(call, req)
			if e != nil {
				var signed *VerifiedACPSemanticError
				if errors.As(e, &signed) && signed.Verified() && signed.Status() == ACPResultStatusPolicyDenied {
					r.State = "policy_denied"
				}
				break
			}
			raw := grant.ExactRouteGrant
			sign1, e := parseRouteGrantSign1(raw)
			if e != nil || !bytes.Equal(sign1.kid, pair.RouteKID) || sign1.verify(pair.RouteIssuer) != nil {
				clear(raw)
				done()
				return ErrBindingMismatch
			}
			value, e := decodeCBORExact(sign1.payload, defaultCBORLimits())
			fields, ok := value.(map[uint64]any)
			if e == nil && ok && verifyRouteGrantFields(fields, VerificationContext{Key: req.Key, Intent: req.Intent, NowUnix: providerCfg.NowUnix()}) == nil {
				r.State = "grant_verified_control_only"
				if opening {
					app, e = wirepeer.NewHeldLabApplication(op.Gateway, proofPrivate)
					if e == nil {
						e = admission.first(call, heldAdmissionRequest{Owner: device.ID, Proof: public.Proof, Leaf: app.Leaf(), Wire: raw})
					}
					if e != nil {
						clear(raw)
						done()
						return ErrBindingMismatch
					}
					ids, e := app.Open(call, raw, pair.RouteIssuer, op.Trace)
					if e != nil {
						clear(raw)
						done()
						return ErrBindingMismatch
					}
					r.State = "application_open"
					r.Stream = &ids
				}
			}
			clear(raw)
		case "app_read":
			if admission == nil || app == nil || !bytes.Equal(f.Body, []byte("{}")) {
				done()
				return ErrInvalidAuthority
			}
			ids, marker, e := app.Read(call)
			if e != nil {
				done()
				return ErrBindingMismatch
			}
			r.Stream = &ids
			r.Marker = marker
			r.State = "application_data"
			if marker == "remote_reset" {
				revoked = true
				r.State = "application_revoked"
			}
		case "app_deny":
			if admission == nil || app == nil || !revoked || !bytes.Equal(f.Body, []byte("{}")) {
				done()
				return ErrInvalidAuthority
			}
			if e = app.Denied(call); e != nil {
				done()
				return ErrBindingMismatch
			}
			r.State = "application_denied"
		case "app_fresh_deny":
			if admission == nil || app == nil || !revoked || !bytes.Equal(f.Body, []byte("{}")) {
				done()
				return ErrInvalidAuthority
			}
			if e = app.FreshDenied(call); e != nil {
				done()
				return ErrBindingMismatch
			}
			r.State = "application_tls_denied"
		case "app_additional":
			var next struct{ Trace string }
			if admission == nil || app == nil || revoked || heldClientCanonical(f.Body, &next) != nil {
				done()
				return ErrInvalidAuthority
			}
			ids, e := app.Additional(call, next.Trace)
			if e != nil {
				done()
				return ErrBindingMismatch
			}
			r.Stream = &ids
			r.State = "application_additional"
		case "quit":
			if !bytes.Equal(f.Body, []byte("{}")) {
				done()
				return ErrInvalidAuthority
			}
			done()
			r.State = "disconnected"
			return enc.Encode(r)
		}
		done()
		clear(f.Body)
		if e = enc.Encode(r); e != nil {
			return e
		}
	}
	return ErrInvalidAuthority
}
