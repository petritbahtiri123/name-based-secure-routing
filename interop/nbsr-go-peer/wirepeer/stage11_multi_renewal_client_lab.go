//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"nbsr.local/interop/nbsr-go-peer/internal/authority"
)

// Private loopback client loop. It owns one request at a time and never opens
// a replacement stream or accepts an unverified extension.
type renewalLabClient struct {
	mu                   sync.Mutex
	generation, revision uint64
	deadline             int64
	stopped              bool
	cancel               context.CancelFunc
	done                 chan struct{}
}

func (c *renewalLabClient) snapshot() (uint64, uint64, int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation, c.revision, c.deadline, !c.stopped && time.Now().Unix() < c.deadline
}
func (c *renewalLabClient) close() {
	c.cancel()
	<-c.done
}

func startRenewalLabClient(parent context.Context, endpoint string, server *x509.Certificate, client tls.Certificate, key ed25519.PrivateKey, operator, issuer ed25519.PublicKey, installation [16]byte, peer *TransportSession, channel *ServiceChannel, wire []byte) (*renewalLabClient, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "/reauthorize" || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return nil, errLiveLab
	}
	addr, err := netip.ParseAddrPort(u.Host)
	if err != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 || server == nil || client.Leaf == nil || len(key) != ed25519.PrivateKeySize || len(operator) != 32 || len(issuer) != 32 || installation == ([16]byte{}) || peer == nil || channel == nil {
		return nil, errLiveLab
	}
	now := time.Now()
	grant, err := authority.VerifyRouteGrant(wire, issuer, []byte("stage11-fixture"), uint64(now.Unix()))
	if err != nil {
		return nil, errLiveLab
	}
	proof := [32]byte(key.Public().(ed25519.PublicKey))
	if grant.ServiceID != serviceName || grant.ClientSessionKeyThumbprint != sha256.Sum256(proof[:]) || grant.Digest != channel.grantDigest || grant.ExpiresAt <= uint64(now.Unix()) || grant.ExpiresAt > uint64(client.Leaf.NotAfter.Unix()) || grant.ExpiresAt <= grant.NotBefore || grant.ExpiresAt-grant.NotBefore < 3 || grant.ExpiresAt-grant.NotBefore > uint64(splitMultiMaxGrantTTL/time.Second) {
		return nil, errLiveLab
	}
	session := peer.config.SessionID
	channelID := channel.ChannelID()
	exporter, err := peer.client.ExportKeyingMaterial(renewalLabBindingContext(installation, session, channelID, grant.Digest))
	if err != nil || len(exporter) != 32 {
		return nil, errLiveLab
	}
	binding := sha256.Sum256(exporter)
	clear(exporter)
	roots := x509.NewCertPool()
	roots.AddCert(server)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: ingressName, Certificates: []tls.Certificate{client}, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true, MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithCancel(parent)
	state := &renewalLabClient{generation: 1, deadline: int64(grant.ExpiresAt), cancel: cancel, done: make(chan struct{})}
	request := renewalLabRequest{Installation: installation, Device: sha256.Sum256(client.Leaf.Raw), Proof: proof, Binding: binding, Service: serviceName, Session: session, Channel: channelID, Previous: grant.Digest, Generation: 1, Seconds: grant.ExpiresAt - grant.NotBefore}
	go func() {
		defer close(state.done)
		defer transport.CloseIdleConnections()
		defer peer.Close()
		defer func() { state.mu.Lock(); state.stopped = true; state.mu.Unlock() }()
		deadline := now.Add(time.Unix(int64(grant.ExpiresAt), 0).Sub(now))
		lastClock := now.Unix()
		revision := uint64(0)
		// Closing the local session at the last verified deadline also covers
		// the case where a renewal committed remotely but its reply was lost.
		failClosed := func() {
			state.mu.Lock()
			state.stopped = true
			state.mu.Unlock()
			timer := time.NewTimer(max(time.Until(deadline), 0))
			defer timer.Stop()
			select {
			case <-ctx.Done():
			case <-timer.C:
				_ = peer.Close()
			}
		}
		margin := min(time.Duration(request.Seconds)*time.Second/2, 30*time.Second)
		for request.Generation < splitMultiMaxRevisions {
			timer := time.NewTimer(max(time.Until(deadline.Add(-margin)), 0))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if current := time.Now(); !current.Before(deadline) || current.Unix() < lastClock {
				failClosed()
				return
			}
			request.Request = randomFixtureID()
			signed, err := signRenewalLabRequest(request, key)
			if err != nil {
				failClosed()
				return
			}
			raw, err := json.Marshal(signed)
			if err != nil {
				failClosed()
				return
			}
			// Exactly these bytes are retried until the previous deadline.
			for {
				callCtx, callCancel := context.WithDeadline(ctx, minTimeRenewal(deadline, time.Now().Add(time.Second)))
				req, err := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(raw))
				if err != nil {
					callCancel()
					failClosed()
					return
				}
				req.Header.Set("Content-Type", "application/json")
				resp, err := httpClient.Do(req)
				var receipt []byte
				status := 0
				if err == nil {
					status = resp.StatusCode
					receipt, err = io.ReadAll(io.LimitReader(resp.Body, renewalLabMaxBody+1))
					resp.Body.Close()
					if resp.ProtoMajor != 2 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.DidResume || len(resp.TLS.PeerCertificates) != 1 || !bytes.Equal(resp.TLS.PeerCertificates[0].Raw, server.Raw) {
						err = errLiveLab
						status = http.StatusForbidden
					}
				}
				callCancel()
				now := time.Now()
				if ctx.Err() != nil {
					return
				}
				if !now.Before(deadline) || now.Unix() < lastClock {
					failClosed()
					return
				}
				lastClock = now.Unix()
				if err == nil && status == http.StatusOK {
					verified, e := verifyRenewalLabReceipt(receipt, request, operator, issuer, now)
					if e != nil || verified.Body.Revision <= revision || verified.Body.Deadline <= deadline.Unix() || verified.Body.Deadline > client.Leaf.NotAfter.Unix() {
						failClosed()
						return
					}
					revision, deadline = verified.Body.Revision, now.Add(time.Unix(verified.Body.Deadline, 0).Sub(now))
					request.Generation, request.Previous = verified.Body.Generation, verified.Body.Successor
					state.mu.Lock()
					state.generation, state.revision, state.deadline = request.Generation, revision, deadline.Unix()
					state.mu.Unlock()
					clear(receipt)
					break
				}
				clear(receipt)
				if status != 0 && !(status == http.StatusOK && err != nil) && status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable {
					failClosed()
					return
				}
				retry := time.NewTimer(min(150*time.Millisecond, max(time.Until(deadline), 0)))
				select {
				case <-ctx.Done():
					retry.Stop()
					return
				case <-retry.C:
				}
				if current := time.Now(); !current.Before(deadline) || current.Unix() < lastClock {
					failClosed()
					return
				}
			}
			clear(raw)
		}
		failClosed()
	}()
	return state, nil
}

func minTimeRenewal(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
