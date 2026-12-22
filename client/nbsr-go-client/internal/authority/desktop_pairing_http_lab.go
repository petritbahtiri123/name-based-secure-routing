//go:build roadmap_fixture

package authority

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// This is a loopback-only lab adapter, separate from the frozen ACP wire.
// Operator approval never travels through these client endpoints.
const (
	desktopLabSubmitPath         = "/lab/desktop/pair/submit"
	desktopLabIssuePath          = "/lab/desktop/pair/issue"
	desktopLabPairingContentType = "application/vnd.nbsr.lab-pairing-v1"
	desktopLabCSRLimit           = 4096
	desktopLabCertLimit          = 4096
	desktopLabPairingLimit       = 8 + maxEnrollmentRequestBodySize + desktopLabCSRLimit + ed25519.SignatureSize
)

func desktopLabPairBody(wire, csr, proof []byte) ([]byte, error) {
	if len(wire) == 0 || len(wire) > maxEnrollmentRequestBodySize || len(csr) == 0 || len(csr) > desktopLabCSRLimit || (len(proof) != 0 && len(proof) != ed25519.SignatureSize) {
		return nil, ErrInvalidAuthority
	}
	body := make([]byte, 8, 8+len(wire)+len(csr)+len(proof))
	binary.BigEndian.PutUint32(body[:4], uint32(len(wire)))
	binary.BigEndian.PutUint32(body[4:8], uint32(len(csr)))
	body = append(body, wire...)
	body = append(body, csr...)
	body = append(body, proof...)
	return body, nil
}

func desktopLabParsePairBody(body []byte, proofLen int) (wire, csr, proof []byte, ok bool) {
	if len(body) < 8 || len(body) > desktopLabPairingLimit {
		return
	}
	w, c := binary.BigEndian.Uint32(body[:4]), binary.BigEndian.Uint32(body[4:8])
	if w == 0 || w > maxEnrollmentRequestBodySize || c == 0 || c > desktopLabCSRLimit || uint64(len(body)) != 8+uint64(w)+uint64(c)+uint64(proofLen) {
		return
	}
	return body[8 : 8+w], body[8+w : 8+w+c], body[8+w+c:], true
}

func desktopLabPairingHandler(gate *desktopBootstrapLab, acp http.Handler) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != desktopLabSubmitPath && r.URL.Path != desktopLabIssuePath {
			acp.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		remote, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !net.ParseIP(remote).IsLoopback() || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.NegotiatedProtocol != "h2" || r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.Header.Get("Content-Type") != desktopLabPairingContentType {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, desktopLabPairingLimit))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		proofLen := 0
		if r.URL.Path == desktopLabIssuePath {
			proofLen = ed25519.SignatureSize
		}
		wire, csr, proof, ok := desktopLabParsePairBody(body, proofLen)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var out []byte
		if proofLen == 0 {
			var code string
			var fingerprint [32]byte
			code, fingerprint, err = gate.Submit(r.Context(), wire, csr)
			if err == nil {
				out = append([]byte(code), fingerprint[:]...)
			}
		} else {
			out, err = gate.Issue(r.Context(), wire, csr, proof)
		}
		if errors.Is(err, ErrBootstrapUnauthorized) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil || len(out) == 0 || len(out) > desktopLabCertLimit {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", desktopLabPairingContentType)
		_, _ = w.Write(out)
	})
}

type desktopLabHTTPExchange struct{ http *boundedHTTP2Client }

func newDesktopLabHTTPExchange(cfg HTTPProviderConfig) (*desktopLabHTTPExchange, error) {
	if cfg.TLSConfig == nil || cfg.TLSConfig.RootCAs == nil || cfg.TLSConfig.ServerName == "" || cfg.TLSConfig.InsecureSkipVerify {
		return nil, ErrInvalidAuthority
	}
	tlsConfig := cfg.TLSConfig.Clone()
	tlsConfig.RootCAs = tlsConfig.RootCAs.Clone()
	if len(tlsConfig.Certificates) != 0 || tlsConfig.GetClientCertificate != nil {
		return nil, ErrInvalidAuthority
	}
	opts := cfg.Options
	opts.MaxAttempts = 1
	opts.MaxConcurrent = 1
	h, err := newBoundedHTTP2Client(cfg.Endpoint, tlsConfig, opts)
	if err != nil {
		return nil, err
	}
	if !net.ParseIP(h.endpoint.Hostname()).IsLoopback() {
		_ = h.Close()
		return nil, ErrInvalidAuthority
	}
	return &desktopLabHTTPExchange{http: h}, nil
}

func (x *desktopLabHTTPExchange) post(ctx context.Context, path string, body []byte, limit int) ([]byte, error) {
	if ctx == nil || x.http.closed.Load() {
		return nil, ErrNotReady
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case x.http.semaphore <- struct{}{}:
		defer func() { <-x.http.semaphore }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	url := *x.http.endpoint
	url.Path = path
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.GetBody = nil // do not replay a possibly committed pairing operation
	req.Header.Set("Content-Type", desktopLabPairingContentType)
	req.Header.Set("Accept", desktopLabPairingContentType)
	resp, err := x.http.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.NegotiatedProtocol != "h2" {
		return nil, ErrInvalidAuthority
	}
	if resp.StatusCode == http.StatusForbidden {
		return nil, ErrBootstrapUnauthorized
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != desktopLabPairingContentType || resp.ContentLength > int64(limit) {
		return nil, ErrInvalidAuthority
	}
	out, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil || len(out) == 0 || len(out) > limit {
		return nil, ErrInvalidAuthority
	}
	return out, nil
}

func (x *desktopLabHTTPExchange) Submit(ctx context.Context, wire, csr []byte) (string, [32]byte, error) {
	var fingerprint [32]byte
	body, err := desktopLabPairBody(wire, csr, nil)
	if err != nil {
		return "", fingerprint, err
	}
	out, err := x.post(ctx, desktopLabSubmitPath, body, 40)
	if err != nil {
		return "", fingerprint, err
	}
	if len(out) != 40 {
		return "", fingerprint, ErrInvalidAuthority
	}
	copy(fingerprint[:], out[8:])
	return string(out[:8]), fingerprint, nil
}
func (x *desktopLabHTTPExchange) Issue(ctx context.Context, wire, csr, proof []byte) ([]byte, error) {
	if len(proof) != ed25519.SignatureSize {
		return nil, ErrInvalidAuthority
	}
	body, err := desktopLabPairBody(wire, csr, proof)
	if err != nil {
		return nil, err
	}
	return x.post(ctx, desktopLabIssuePath, body, desktopLabCertLimit)
}
func (x *desktopLabHTTPExchange) Close() error { return x.http.Close() }
