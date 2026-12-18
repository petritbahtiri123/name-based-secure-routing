//go:build nbsr_local_runtime

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

var gatewayExecutable = os.Executable

var invalid = errors.New("local runtime configuration invalid")

// Configuration carries only public material. The signed installation binds
// the exact bytes; changing the origin, client certificate or issuer requires
// a separately provisioned, signed configuration.
type digest32 [32]byte

func (d digest32) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(d[:])) }
func (d *digest32) UnmarshalJSON(raw []byte) error {
	var v string
	if json.Unmarshal(raw, &v) != nil || len(v) != 64 || v != strings.ToLower(v) {
		return invalid
	}
	_, err := hex.Decode(d[:], []byte(v))
	return err
}

type runtimeConfig struct {
	Version              string         `json:"version"`
	Installation         digest32       `json:"installation"`
	AuthorityKey         digest32       `json:"authority_key"`
	SourceOperator       string         `json:"source_operator"`
	Gateway              netip.AddrPort `json:"gateway"`
	Proxy                netip.AddrPort `json:"reserved_proxy"`
	Origin               netip.AddrPort `json:"origin"`
	TLSCertificateSHA256 digest32       `json:"tls_certificate_sha256"`
	Routes               []routeConfig  `json:"routes"`
}
type routeConfig struct {
	Service              string   `json:"service"`
	SourceEdge           string   `json:"source_edge"`
	DestinationOperator  string   `json:"destination_operator"`
	DestinationEdge      string   `json:"destination_edge"`
	IssuerKID            string   `json:"issuer_kid"`
	Port                 uint16   `json:"port"`
	Issuer               digest32 `json:"issuer"`
	ClientProof          digest32 `json:"client_proof"`
	GrantDigest          digest32 `json:"grant_digest"`
	ClientCertificateDER []byte   `json:"client_certificate_der"`
}
type options struct{ config, policy, floor, cert, key, signer, authorityState, authorityKey string }

func localFile(name string) (string, error) {
	if strings.HasPrefix(name, "//") || strings.HasPrefix(name, `\\`) {
		return "", invalid
	}
	p, err := filepath.Abs(name)
	if err != nil || name == "" {
		return "", invalid
	}
	q, err := filepath.EvalSymlinks(p)
	if err != nil || q != p {
		return "", invalid
	}
	s, err := os.Lstat(p)
	if err != nil || !s.Mode().IsRegular() {
		return "", invalid
	}
	return p, nil
}
func readLocal(name string, max int) ([]byte, error) {
	p, err := localFile(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if err != nil || len(raw) > max {
		return nil, invalid
	}
	return raw, nil
}

// Check shape before typed decoding. This forbids duplicate and case-variant
// keys, and enforces bounded nesting even before shape validation.
func scanJSON(d *json.Decoder, depth int) error {
	if depth > 12 {
		return invalid
	}
	t, err := d.Token()
	if err != nil {
		return invalid
	}
	delim, ok := t.(json.Delim)
	if !ok {
		return nil
	}
	if delim != '{' && delim != '[' {
		return invalid
	}
	seen := map[string]bool{}
	for d.More() {
		if delim == '{' {
			key, err := d.Token()
			word, ok := key.(string)
			if err != nil || !ok || word != strings.ToLower(word) || seen[word] {
				return invalid
			}
			seen[word] = true
		}
		if err := scanJSON(d, depth+1); err != nil {
			return err
		}
	}
	_, err = d.Token()
	return err
}
func decodeClosed(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if scanJSON(d, 0) != nil {
		return invalid
	}
	if _, err := d.Token(); err != io.EOF {
		return invalid
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return invalid
	}
	return nil
}

func operatorInput(o options) (runtimeConfig, authority.LocalRuntimeInstallation, [][32]byte, error) {
	var c runtimeConfig
	var i authority.LocalRuntimeInstallation
	raw, err := readLocal(o.config, 65536)
	if err != nil || decodeClosed(raw, &c) != nil || c.Version != "nbsr-local-runtime-v1" ||
		len(c.Routes) < 1 || len(c.Routes) > 2 || o.floor == "" {
		return c, i, nil, invalid
	}
	floor, err := filepath.Abs(o.floor)
	if err != nil {
		return c, i, nil, invalid
	}
	i = authority.LocalRuntimeInstallation{Installation: [32]byte(c.Installation), ConfigDigest: sha256.Sum256(raw), AuthorityKey: [32]byte(c.AuthorityKey),
		SourceOperator: c.SourceOperator, Gateway: c.Gateway, Proxy: c.Proxy, Origin: c.Origin, RetainedStatePath: floor}
	body, err := readLocal(o.policy, 4096)
	var offered []digest32
	if err != nil || decodeClosed(body, &offered) != nil || offered == nil || len(offered) > 2 {
		return c, i, nil, invalid
	}
	policy := make([][32]byte, 0, len(offered))
	for _, allow := range offered {
		matched := false
		for _, r := range c.Routes {
			matched = matched || r.GrantDigest == allow
		}
		if !matched {
			return c, i, nil, invalid
		}
		policy = append(policy, [32]byte(allow))
	}
	return c, i, policy, nil
}

func loadRuntime(o options) (authority.LocalRuntimeInstallation, tls.Certificate, []wirepeer.LocalHTTPRoute, [][32]byte, error) {
	c, i, policy, err := operatorInput(o)
	var cert tls.Certificate
	fail := func() (authority.LocalRuntimeInstallation, tls.Certificate, []wirepeer.LocalHTTPRoute, [][32]byte, error) {
		return i, cert, nil, nil, invalid
	}
	if err != nil {
		return fail()
	}
	if _, err := localFile(i.RetainedStatePath); err != nil {
		return fail()
	}
	crt, err := readLocal(o.cert, 65536)
	if err != nil {
		return fail()
	}
	key, err := readLocal(o.key, 65536)
	if err != nil {
		return fail()
	}
	cert, err = tls.X509KeyPair(crt, key)
	clear(key)
	if err != nil || len(cert.Certificate) != 1 || c.TLSCertificateSHA256 == ([32]byte{}) ||
		sha256.Sum256(cert.Certificate[0]) != c.TLSCertificateSHA256 {
		return fail()
	}
	routes := make([]wirepeer.LocalHTTPRoute, 0, len(c.Routes))
	for _, r := range c.Routes {
		peer, err := x509.ParseCertificate(r.ClientCertificateDER)
		if err != nil {
			return fail()
		}
		routes = append(routes, wirepeer.LocalHTTPRoute{Service: r.Service, SourceOperator: c.SourceOperator,
			SourceEdge: r.SourceEdge, DestinationOperator: r.DestinationOperator, DestinationEdge: r.DestinationEdge,
			IssuerKID: r.IssuerKID, Port: r.Port, Issuer: [32]byte(r.Issuer), ClientProof: [32]byte(r.ClientProof), GrantDigest: [32]byte(r.GrantDigest),
			ClientCertificate: peer})
	}
	return i, cert, routes, policy, nil
}

func serve(ctx context.Context, o options, out io.Writer) error {
	install, cert, routes, policy, err := loadRuntime(o)
	if err != nil {
		return err
	}
	var signer string
	var signerArgs []string
	if o.signer != "" && o.authorityState == "" && o.authorityKey == "" {
		signer, err = localFile(o.signer)
	} else if o.signer == "" && o.authorityState != "" && o.authorityKey != "" {
		signer, err = gatewayExecutable()
		in := []string{o.config, o.policy, o.floor, o.authorityState, o.authorityKey}
		signerArgs = []string{"-authority-mode", "serve"}
		for j, name := range []string{"-config", "-policy", "-retained-state", "-authority-state", "-authority-key"} {
			abs, e := filepath.Abs(in[j])
			if e != nil {
				return invalid
			}
			signerArgs = append(signerArgs, name, abs)
		}
	} else {
		return invalid
	}
	if err != nil {
		return invalid
	}
	var listener *wirepeer.LocalHTTPGateway
	var gate grantGate
	source := func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, signer, signerArgs...)
		cmd.Dir = filepath.Dir(signer)
		cmd.Env = []string{}
		for _, name := range []string{"SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LOCALAPPDATA"} {
			if value, ok := os.LookupEnv(name); ok {
				cmd.Env = append(cmd.Env, name+"="+value)
			}
		}
		return cmd
	}
	owner, err := authority.StartLocalRuntime(ctx, install, policy, source,
		func(addr netip.AddrPort, _ func([32]byte) bool) (io.Closer, error) {
			var err error
			listener, err = wirepeer.BindLocalHTTPGateway(addr, install.Origin, cert, routes, gate.permit, gate.attach)
			if err != nil {
				return nil, err
			}
			return listener, nil
		})
	if err != nil {
		if owner != nil {
			err = errors.Join(err, owner.Close())
		}
		return err
	}
	if ctx.Err() != nil {
		return errors.Join(ctx.Err(), owner.Close())
	}
	pins := make([][32]byte, 0, len(routes))
	for _, r := range routes {
		pins = append(pins, r.GrantDigest)
	}
	current, err := authority.RefreshLocalRuntime(ctx, install, pins, source)
	if err != nil {
		return errors.Join(err, owner.Close())
	}
	gate.apply(current)
	refresh, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(300 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-refresh.Done():
				return
			case <-ticker.C:
				query, cancel := context.WithTimeout(refresh, 2*time.Second)
				decision, err := authority.RefreshLocalRuntime(query, install, pins, source)
				cancel()
				if err == nil {
					gate.apply(decision)
				}
			}
		}
	}()
	defer func() { stop(); <-done; gate.apply(authority.LocalRuntimeDecision{}) }()

	if err := json.NewEncoder(out).Encode(map[string]any{"status": "LOCAL_GATEWAY_ACTIVE", "gateway": install.Gateway.String(), "pid": os.Getpid()}); err != nil {
		return errors.Join(err, owner.Close())
	}
	return errors.Join(listener.Serve(ctx), owner.Close())
}

func main() {
	var o options
	flag.StringVar(&o.config, "config", "", "Signed local runtime configuration")
	flag.StringVar(&o.policy, "policy", "", "Local signed-policy input")
	flag.StringVar(&o.floor, "retained-state", "", "Separately provisioned retained state")
	flag.StringVar(&o.cert, "tls-cert", "", "Gateway certificate PEM")
	flag.StringVar(&o.key, "tls-key", "", "Gateway private key PEM")
	flag.StringVar(&o.signer, "authority-exe", "", "Explicitly trusted operator authority executable")
	flag.StringVar(&o.authorityState, "authority-state", "", "Separate authority state")
	flag.StringVar(&o.authorityKey, "authority-key", "", "Protected local operator key")
	mode := flag.String("authority-mode", "", "Explicit owner operation: keygen, init, update or serve")
	runSeconds := flag.Int("run-seconds", 0, "Optional local runtime limit (1-300 seconds)")
	flag.Parse()
	if flag.NArg() != 0 || *runSeconds < 0 || *runSeconds > 300 || (*mode != "" && *runSeconds != 0) {
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *mode != "" {
		if err := ownerOperation(ctx, *mode, o); err != nil {
			os.Exit(2)
		}
		return
	}
	if *runSeconds > 0 {
		bounded, stop := context.WithTimeout(ctx, time.Duration(*runSeconds)*time.Second)
		defer stop()
		ctx = bounded
	}
	if err := serve(ctx, o, os.Stdout); err != nil {
		reason := "operator_authority_unavailable"
		code := 1
		if errors.Is(err, invalid) {
			reason = "runtime_input_invalid"
			code = 2
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "START_BLOCKED", "reason": reason, "ready": false})
		os.Exit(code)
	}
}

func ownerOperation(ctx context.Context, mode string, o options) error {
	if mode == "mkdir" {
		dir, err := filepath.Abs(o.authorityState)
		if o.authorityState == "" || err != nil {
			return invalid
		}
		return authority.CreateLocalOperatorDirectory(dir)
	}

	key, err := filepath.Abs(o.authorityKey)
	if o.authorityKey == "" || err != nil {
		return invalid
	}
	if mode == "keygen" {
		pub, err := authority.NewLocalOperatorKey(key)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"authority_key_hex": hex.EncodeToString(pub[:])})
	}
	state, err := filepath.Abs(o.authorityState)
	if o.authorityState == "" || err != nil {
		return invalid
	}
	_, i, grants, err := operatorInput(o)
	if err != nil {
		return err
	}
	switch mode {
	case "init":
		return authority.ProvisionLocalOperator(ctx, i, state, key, grants)
	case "update":
		return authority.UpdateLocalOperatorPolicy(ctx, i, state, key, grants)
	case "serve":
		return authority.ServeLocalOperatorStartup(ctx, i, state, key, os.Stdin, os.Stdout)
	default:
		return invalid
	}
}
