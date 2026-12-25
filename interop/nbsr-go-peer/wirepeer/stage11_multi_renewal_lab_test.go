//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"nbsr.local/interop/nbsr-go-peer/internal/authority"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

func TestSplitMultiRenewableOriginalStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	now := time.Now()
	a, err := newSplitMultiRenewalAuthority(now, randomFixtureID(), 4, 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	clients := make([]*liveClientFixture, 2)
	ids := []string{"00000000000000000000000000000001", "00000000000000000000000000000002"}
	sends := []chan byte{make(chan byte, 1), make(chan byte, 1)}
	done := []chan struct{}{make(chan struct{}), make(chan struct{})}
	var mu sync.Mutex
	hits := map[string]int{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-NBSR-Lab-Request-ID")
		mu.Lock()
		hits[id]++
		mu.Unlock()
		index := -1
		for i, x := range ids {
			if id == x {
				index = i
			}
		}
		if index < 0 {
			http.Error(w, "unexpected", 400)
			return
		}
		defer close(done[index])
		w.Header().Set("Content-Length", "5")
		_, _ = io.WriteString(w, "P")
		w.(http.Flusher).Flush()
		for i := 0; i < 4; i++ {
			select {
			case b := <-sends[index]:
				_, _ = w.Write([]byte{b})
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			case <-ctx.Done():
				return
			}
		}
	}))
	defer origin.Close()
	gateway, err := bindLiveGatewayAt(ctx, a.gate, netip.MustParseAddrPort("127.0.0.1:0"), server, [32]byte(a.issuer.Public().(ed25519.PublicKey)), netip.MustParseAddrPort(origin.Listener.Addr().String()), splitTrace)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := gateway.close(); err != nil {
			t.Error(err)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if len(a.renewal.leases) != 0 {
			t.Error("renewable channel ownership retained after cleanup")
		}
	}()
	receiptKey, err := a.gate.enableWithdrawalReceipts()
	if err != nil {
		t.Fatal(err)
	}
	labels := make([]string, 2)
	grants := make([]splitPairMsg, 2)
	for i := range clients {
		c, e := makeLiveClient(t.TempDir(), "renew", tls.Certificate{Certificate: server.Certificate})
		if e != nil {
			t.Fatal(e)
		}
		clients[i] = c
		c.ready.Endpoint = gateway.listener.Addr().String()
		if e = splitMultiDeniedTLS(ctx, c); e != nil {
			t.Fatal("pregrant", e)
		}
		code := []string{"11111111", "22222222"}[i]
		q := splitMultiPairForClient(t, time.Now(), a.registry.installation, c, code)
		labels[i], e = a.submit(time.Now(), q, splitPickup(ids[i]))
		if e != nil {
			t.Fatal(e)
		}
		if e = a.approve(time.Now(), labels[i], code, sha256.Sum256(c.tls.Certificate[0])); e != nil {
			t.Fatal(e)
		}
		ttl := 5 * time.Second
		if i == 1 {
			ttl = 15 * time.Second
		}
		if _, _, e = a.grantRenewalEntitlement(time.Now(), labels[i], serviceName, 8*time.Hour, ttl); e != nil {
			t.Fatal(e)
		}
		grants[i], e = a.take(time.Now(), labels[i], splitPickup(ids[i]))
		if e != nil {
			t.Fatal(e)
		}
		splitMultiSetGrant(c, a, grants[i], gateway.listener.Addr().String())
	}
	roots := x509.NewCertPool()
	for _, c := range clients {
		roots.AddCert(c.tls.Leaf)
	}
	control := httptest.NewUnstartedServer(a.renewalHTTP())
	control.EnableHTTP2 = true
	control.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true}
	control.StartTLS()
	defer control.Close()
	controlRoots := x509.NewCertPool()
	controlRoots.AddCert(server.Leaf)
	httpClients := make([]*http.Client, 2)
	for i, c := range clients {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: controlRoots, ServerName: ingressName, Certificates: []tls.Certificate{c.tls}, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		httpClients[i] = &http.Client{Transport: tr}
	}
	streams := make([]*splitMultiActiveStream, 2)
	for i, c := range clients {
		streams[i], err = splitMultiOpen(ctx, c.client, ids[i])
		if err != nil {
			t.Fatal(err)
		}
		defer streams[i].close()
		var p [1]byte
		if _, err = io.ReadFull(streams[i].body, p[:]); err != nil || p[0] != 'P' {
			t.Fatal("initial bytes", err)
		}
	}
	original := streams[0]
	session, channel, stream := original.peer.config.SessionID, original.channel.ChannelID(), original.stream.StreamID()
	siblingSession, siblingChannel, siblingStream := streams[1].peer.config.SessionID, streams[1].channel.ChannelID(), streams[1].stream.StreamID()
	first, err := authority.VerifyRouteGrant(grants[0].Grant, a.issuer.Public().(ed25519.PublicKey), []byte("stage11-fixture"), grants[0].Epoch)
	if err != nil {
		t.Fatal(err)
	}
	initial := sha256.Sum256(grants[0].Grant)
	exporter, err := original.peer.client.ExportKeyingMaterial(renewalLabBindingContext(a.registry.installation, session, channel, initial))
	if err != nil || len(exporter) != 32 {
		t.Fatal("connection binding", err)
	}
	binding := sha256.Sum256(exporter)
	clear(exporter)
	request := renewalLabRequest{Installation: a.registry.installation, Device: sha256.Sum256(clients[0].tls.Certificate[0]), Proof: clients[0].public(), Binding: binding, Service: serviceName, Session: session, Channel: channel, Previous: initial, Request: randomFixtureID(), Generation: 1, Seconds: 9}
	call := func(client *http.Client, body renewalLabRequest, key ed25519.PrivateKey) ([]byte, int) {
		t.Helper()
		signed, e := signRenewalLabRequest(body, key)
		if e != nil {
			t.Fatal(e)
		}
		raw, e := json.Marshal(signed)
		if e != nil {
			t.Fatal(e)
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodPost, control.URL+"/reauthorize", bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		response, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		if response.ProtoMajor != 2 {
			t.Fatal("control not HTTP/2")
		}
		result, e := io.ReadAll(io.LimitReader(response.Body, 8193))
		if e != nil || len(result) > 8192 {
			t.Fatal("control response", e)
		}
		return result, response.StatusCode
	}
	if _, status := call(httpClients[1], request, clients[0].proof); status != http.StatusForbidden {
		t.Fatal("cross-device TLS accepted", status)
	}
	if _, status := call(httpClients[0], request, clients[1].proof); status != http.StatusForbidden {
		t.Fatal("wrong PoP accepted", status)
	}
	wrongBinding := request
	wrongBinding.Binding[0] ^= 1
	if _, status := call(httpClients[0], wrongBinding, clients[0].proof); status != http.StatusForbidden {
		t.Fatal("wrong exporter binding accepted", status)
	}
	raw, status := call(httpClients[0], request, clients[0].proof)
	if status != 200 {
		t.Fatal("first renew", status)
	}
	// Lose the first receipt, resubmit the exact request; it must return the exact same receipt and not extend authority.
	beforeRetry := splitMultiRetentionSnapshot(t, a)
	replay, status := call(httpClients[0], request, clients[0].proof)
	if status != 200 || !bytes.Equal(raw, replay) {
		t.Fatal("lost receipt replay changed result", status)
	}
	afterRetry := splitMultiRetentionSnapshot(t, a)
	if beforeRetry != afterRetry {
		t.Fatal("exact retry changed revision, replay state or retained floor files")
	}
	t.Logf("exact cached retry: revision=%d floor rows=%d logical bytes=%d; observed delta revisions/files/bytes=0/0/0; names, hashes and modification timestamps unchanged", afterRetry.Revision, afterRetry.FloorFiles, afterRetry.FloorBytes)
	receipt, err := verifyRenewalLabReceipt(raw, request, a.operator.Public().(ed25519.PublicKey), a.issuer.Public().(ed25519.PublicKey), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if receipt.Body.Deadline <= int64(first.ExpiresAt) || receipt.Body.Generation != 2 {
		t.Fatal("successor not applied")
	}
	conflict := request
	conflict.Previous, conflict.Generation, conflict.Seconds = receipt.Body.Successor, 2, 10
	if _, status := call(httpClients[0], conflict, clients[0].proof); status != http.StatusForbidden {
		t.Fatal("same request ID with different renewal accepted", status)
	}
	for _, bad := range []renewalLabRequest{
		{Installation: request.Installation, Device: request.Device, Proof: request.Proof, Binding: request.Binding, Service: serviceName, Session: randomFixtureID(), Channel: request.Channel, Previous: receipt.Body.Successor, Request: randomFixtureID(), Generation: 2, Seconds: 10},
		{Installation: request.Installation, Device: request.Device, Proof: request.Proof, Binding: request.Binding, Service: serviceName, Session: request.Session, Channel: randomFixtureID(), Previous: receipt.Body.Successor, Request: randomFixtureID(), Generation: 2, Seconds: 10},
	} {
		if _, status := call(httpClients[0], bad, clients[0].proof); status != http.StatusForbidden {
			t.Fatal("cross-session or channel accepted", status)
		}
	}

	waitPast := func(unix int64) {
		t.Helper()
		timer := time.NewTimer(time.Until(time.Unix(unix, 0).Add(100 * time.Millisecond)))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("deadline wait", ctx.Err())
		}
	}
	readByte := func(index int, want byte) {
		t.Helper()
		sends[index] <- want
		var got [1]byte
		if _, err := io.ReadFull(streams[index].body, got[:]); err != nil || got[0] != want {
			t.Fatalf("original stream %d byte %q: %v", index, got, err)
		}
	}
	waitPast(int64(first.ExpiresAt))
	readByte(0, '1')
	readByte(1, 'a')
	second := request
	second.Request = randomFixtureID()
	second.Previous = receipt.Body.Successor
	second.Generation = 2
	second.Seconds = 9
	raw, status = call(httpClients[0], second, clients[0].proof)
	if status != 200 {
		t.Fatal("second renew", status)
	}
	secondReceipt, err := verifyRenewalLabReceipt(raw, second, a.operator.Public().(ed25519.PublicKey), a.issuer.Public().(ed25519.PublicKey), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if secondReceipt.Body.Generation != 3 || secondReceipt.Body.Deadline <= receipt.Body.Deadline {
		t.Fatal("second deadline")
	}
	if _, status = call(httpClients[0], request, clients[0].proof); status != http.StatusForbidden {
		t.Fatal("stale renewal accepted", status)
	}
	waitPast(receipt.Body.Deadline)
	readByte(0, '2')
	readByte(1, 'b')
	if original.peer.config.SessionID != session || original.channel.ChannelID() != channel || original.stream.StreamID() != stream || streams[1].peer.config.SessionID != siblingSession || streams[1].channel.ChannelID() != siblingChannel || streams[1].stream.StreamID() != siblingStream {
		t.Fatal("hidden reconnection")
	}
	third := second
	third.Request = randomFixtureID()
	third.Previous = secondReceipt.Body.Successor
	third.Generation = 3
	third.Seconds = 12
	signedThird, err := signRenewalLabRequest(third, clients[0].proof)
	if err != nil {
		t.Fatal(err)
	}
	// The independently pinned gateway must not acknowledge a retired predecessor
	// while its original connection still carries a live successor.
	target := withdrawalLabIntent{Installation: a.registry.installation,
		Device: request.Device, Digest: receipt.Body.Successor, Generation: 2,
		Revision: secondReceipt.Body.Revision, Challenge: randomFixtureID()}
	if _, err = a.revokeWithReceipt(time.Now(), labels[0], target); err == nil {
		t.Fatal("retired predecessor acknowledged as withdrawal")
	}
	target.Digest, target.Generation = secondReceipt.Body.Successor, 3
	foreign := target
	foreign.Device = sha256.Sum256(clients[1].tls.Certificate[0])
	if _, err = a.revokeWithReceipt(time.Now(), labels[0], foreign); err == nil {
		t.Fatal("foreign device acknowledged")
	}
	// Race the genuine current grant against refresh. An old digest is not a
	// successful withdrawal. If refresh wins, verify the exact signed successor
	// then retry the withdrawal against that current generation.
	type renewalOutcome struct {
		raw []byte
		err error
	}
	start := make(chan struct{})
	renewDone := make(chan renewalOutcome, 1)
	go func() { <-start; raw, e := a.renewLab(third.Device, signedThird); renewDone <- renewalOutcome{raw, e} }()
	close(start)
	withdrawal, revokeErr := a.revokeWithReceipt(time.Now(), labels[0], target)
	renewed := <-renewDone
	if revokeErr != nil {
		if renewed.err != nil {
			t.Fatal("both revoke and renewal rejected", revokeErr, renewed.err)
		}
		next, e := verifyRenewalLabReceipt(renewed.raw, third, a.operator.Public().(ed25519.PublicKey), a.issuer.Public().(ed25519.PublicKey), time.Now())
		if e != nil {
			t.Fatal("unverified renewal", e)
		}
		target.Digest, target.Generation, target.Revision = next.Body.Successor, next.Body.Generation, next.Body.Revision
		withdrawal, revokeErr = a.revokeWithReceipt(time.Now(), labels[0], target)
	}
	if revokeErr != nil || verifyWithdrawalLabReceipt(withdrawal, target, receiptKey) != nil {
		t.Fatal("missing independently signed current withdrawal receipt", revokeErr)
	}
	if verifyWithdrawalLabReceipt(withdrawal, target, a.operator.Public().(ed25519.PublicKey)) == nil {
		t.Fatal("authority key accepted as gateway receipt signer")
	}
	stale := target
	stale.Challenge = randomFixtureID()
	if verifyWithdrawalLabReceipt(withdrawal, stale, receiptKey) == nil {
		t.Fatal("receipt replayed for another decision")
	}
	tampered := withdrawal
	tampered.Body.Revision++
	if verifyWithdrawalLabReceipt(tampered, target, receiptKey) == nil {
		t.Fatal("altered receipt accepted")
	}
	if _, err = a.revokeWithReceipt(time.Now(), labels[0], target); err == nil {
		t.Fatal("duplicate withdrawal emitted a new receipt")
	}
	// The gate itself must not sign an arbitrary follow-up decision using a
	// retired digest and a later snapshot after the device was withdrawn.
	if _, err = a.gate.signAppliedWithdrawal(target); err == nil {
		t.Fatal("gateway signed a consumed withdrawal preview")
	}
	forged := target
	forged.Digest = initial
	forged.Generation = 1
	forged.Challenge = randomFixtureID()
	if _, err = a.gate.signAppliedWithdrawal(forged); err == nil {
		t.Fatal("gateway signed an unprepared retired predecessor")
	}
	if _, status := call(httpClients[0], third, clients[0].proof); status != http.StatusForbidden {
		t.Fatal("renewal racing revoke resurrected target", status)
	}
	var one [1]byte
	n, err := original.body.Read(one[:])
	var reset *quic.StreamError
	if n != 0 || !errors.As(err, &reset) || !reset.Remote {
		t.Fatalf("target not remotely reset: %d %v", n, err)
	}
	if _, status = call(httpClients[0], second, clients[0].proof); status != http.StatusForbidden {
		t.Fatal("revoked replay accepted", status)
	}
	if err = splitMultiDeniedTLS(ctx, clients[0]); err != nil {
		t.Fatal("fresh revoked access", err)
	}
	select {
	case <-done[0]:
	case <-ctx.Done():
		t.Fatal("target origin not stopped")
	}
	readByte(1, 'c')
	bGrant, err := authority.VerifyRouteGrant(grants[1].Grant, a.issuer.Public().(ed25519.PublicKey), []byte("stage11-fixture"), grants[1].Epoch)
	if err != nil {
		t.Fatal(err)
	}
	waitPast(int64(bGrant.ExpiresAt))
	n, err = streams[1].body.Read(one[:])
	reset = nil
	if n != 0 || !errors.As(err, &reset) || !reset.Remote {
		t.Fatalf("unrenewed sibling expired without explicit reset: %d %v", n, err)
	}
	if err = splitMultiDeniedTLS(ctx, clients[1]); err != nil {
		t.Fatal("expired fresh admission", err)
	}
	select {
	case <-done[1]:
	case <-ctx.Done():
		t.Fatal("expired origin not stopped")
	}
	mu.Lock()
	defer mu.Unlock()
	if hits[ids[0]] != 1 || hits[ids[1]] != 1 || len(hits) != 2 {
		t.Fatal("origin receipts", hits)
	}
	a.mu.Lock()
	lastRevision := a.revision
	a.mu.Unlock()
	t.Log(fmt.Sprintf("original A crossed two predecessor deadlines; same IDs, lost receipt exact replay, selective remote reset, original B continued until its own unrenewed deadline; revision=%d receipts=%d", lastRevision, len(hits)))
}

// Bounded simultaneous refresh of 30 independent verified TLS/QUIC peers.
// One application stream per peer; not a regional throughput or endurance test.
func TestSplitMultiThirtyConcurrentRenewals(t *testing.T) {
	splitMultiThirtyRenewals(t, false)
}

func TestSplitMultiThirtyAutomaticRenewals(t *testing.T) {
	splitMultiThirtyRenewals(t, true)
}

func splitMultiThirtyRenewals(t *testing.T, automatic bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	const total = 30
	a, err := newSplitMultiRenewalAuthority(time.Now(), randomFixtureID(), 32, 32, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		t.Fatal(err)
	}
	o := &splitMultiWorkerOrigin{seen: make(map[string]bool), held: make(map[string]chan string)}
	origin := httptest.NewServer(http.HandlerFunc(o.serve))
	defer origin.Close()
	gateway, err := bindLiveGatewayAt(ctx, a.gate, netip.MustParseAddrPort("127.0.0.1:0"), server, [32]byte(a.issuer.Public().(ed25519.PublicKey)), netip.MustParseAddrPort(origin.Listener.Addr().String()), splitTrace)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := gateway.close(); e != nil {
			t.Error(e)
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if len(a.renewal.leases) != 0 {
			t.Error("renewable channel ownership retained after cleanup")
		}
	}()
	clients := make([]*liveClientFixture, total)
	labels, ids := make([]string, total), make([]string, total)
	grants := make([]splitPairMsg, total)
	streams := make([]*splitMultiActiveStream, total)
	proofs := make([]string, total)
	roots := x509.NewCertPool()
	for i := range clients {
		c, e := makeLiveClient(t.TempDir(), "refresh", tls.Certificate{Certificate: server.Certificate})
		if e != nil {
			t.Fatal(e)
		}
		clients[i] = c
		roots.AddCert(c.tls.Leaf)
		ids[i] = fmt.Sprintf("%032x", i+1)
		code := fmt.Sprintf("%08d", i+1000)
		q := splitMultiPairForClient(t, time.Now(), a.registry.installation, c, code)
		labels[i], e = a.submit(time.Now(), q, splitPickup(ids[i]))
		if e != nil {
			t.Fatal(i, e)
		}
		if e = a.approve(time.Now(), labels[i], code, sha256.Sum256(c.tls.Certificate[0])); e != nil {
			t.Fatal(i, e)
		}
		if _, _, e = a.grantRenewalEntitlement(time.Now(), labels[i], serviceName, 8*time.Hour, 8*time.Second); e != nil {
			t.Fatal(i, e)
		}
		grants[i], e = a.take(time.Now(), labels[i], splitPickup(ids[i]))
		if e != nil {
			t.Fatal(i, e)
		}
		splitMultiSetGrant(c, a, grants[i], gateway.listener.Addr().String())
	}
	initial := splitMultiRetentionSnapshot(t, a)
	if initial.Revision != 31 || initial.FloorFiles != 31 || initial.FloorBytes != 31*32 {
		t.Fatal("unexpected initial 30-device floor", initial)
	}
	logSplitMultiRetention(t, "30 initial grants", initial)
	control := httptest.NewUnstartedServer(a.renewalHTTP())
	control.EnableHTTP2 = true
	control.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true}
	control.StartTLS()
	defer control.Close()
	cr := x509.NewCertPool()
	cr.AddCert(server.Leaf)
	requests := make([]renewalLabRequest, total)
	signed := make([][]byte, total)
	httpClients := make([]*http.Client, total)
	var oldMax int64
	renewals := make([]*renewalLabClient, total)
	for i, c := range clients {
		streams[i], err = splitMultiOpen(ctx, c.client, ids[i])
		if err != nil {
			t.Fatal("open", i, err)
		}
		defer streams[i].close()
		var one [1]byte
		if _, err = io.ReadFull(streams[i].body, one[:]); err != nil || one[0] != 'P' {
			t.Fatal("prefix", i, err)
		}
		proofs[i] = splitMultiWorkerStreamProof(streams[i])
		prior, e := authority.VerifyRouteGrant(grants[i].Grant, a.issuer.Public().(ed25519.PublicKey), []byte("stage11-fixture"), grants[i].Epoch)
		if e != nil {
			t.Fatal(e)
		}
		oldMax = max(oldMax, int64(prior.ExpiresAt))
		if automatic {
			renewals[i], e = startRenewalLabClient(ctx, control.URL+"/reauthorize", server.Leaf, c.tls, c.proof, a.operator.Public().(ed25519.PublicKey), a.issuer.Public().(ed25519.PublicKey), a.registry.installation, streams[i].peer, streams[i].channel, grants[i].Grant)
			if e != nil {
				t.Fatal("start scheduler", i, e)
			}
			defer renewals[i].close()
			continue
		}
		session, channel := streams[i].peer.config.SessionID, streams[i].channel.ChannelID()
		exp, e := streams[i].peer.client.ExportKeyingMaterial(renewalLabBindingContext(a.registry.installation, session, channel, prior.Digest))
		if e != nil || len(exp) != 32 {
			t.Fatal("binding", i, e)
		}
		requests[i] = renewalLabRequest{Installation: a.registry.installation, Device: sha256.Sum256(c.tls.Certificate[0]), Proof: c.public(), Binding: sha256.Sum256(exp), Service: serviceName, Session: session, Channel: channel, Previous: prior.Digest, Request: randomFixtureID(), Generation: 1, Seconds: 18}
		clear(exp)
		s, e := signRenewalLabRequest(requests[i], c.proof)
		if e != nil {
			t.Fatal(e)
		}
		signed[i], e = json.Marshal(s)
		if e != nil {
			t.Fatal(e)
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: cr, ServerName: ingressName, Certificates: []tls.Certificate{c.tls}, MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		httpClients[i] = &http.Client{Transport: tr}
	}
	if !automatic {
		type outcome struct {
			index   int
			receipt renewalLabReceipt
			err     error
		}
		results := make(chan outcome, total)
		start := make(chan struct{})
		for i := range clients {
			go func() {
				<-start
				out := outcome{index: i}
				req, e := http.NewRequestWithContext(ctx, http.MethodPost, control.URL+"/reauthorize", bytes.NewReader(signed[i]))
				if e != nil {
					out.err = e
					results <- out
					return
				}
				res, e := httpClients[i].Do(req)
				if e != nil {
					out.err = e
					results <- out
					return
				}
				raw, e := io.ReadAll(io.LimitReader(res.Body, 8193))
				_ = res.Body.Close()
				if e != nil || res.StatusCode != 200 || res.ProtoMajor != 2 {
					out.err = fmt.Errorf("renewal HTTP %d: %v", res.StatusCode, e)
					results <- out
					return
				}
				out.receipt, out.err = verifyRenewalLabReceipt(raw, requests[i], a.operator.Public().(ed25519.PublicKey), a.issuer.Public().(ed25519.PublicKey), time.Now())
				results <- out
			}()
		}
		close(start)
		revisions := map[uint64]bool{}
		for range total {
			out := <-results
			if out.err != nil || out.receipt.Body.Deadline <= oldMax || revisions[out.receipt.Body.Revision] || out.receipt.Body.Generation != 2 {
				t.Fatal("concurrent receipt", out.index, out.err)
			}
			revisions[out.receipt.Body.Revision] = true
		}
		a.mu.Lock()
		rev := a.revision
		a.mu.Unlock()
		if rev != 61 || len(revisions) != 30 {
			t.Fatal("nonmonotonic revision", rev, len(revisions))
		}
	}
	wait := time.NewTimer(time.Until(time.Unix(oldMax, 0).Add(100 * time.Millisecond)))
	defer wait.Stop()
	select {
	case <-wait.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if automatic {
		// Every scheduler must independently cross the initial deadline, and
		// commit at least two verified successors. No IPC grants or manual POSTs.
		until := time.Now().Add(3 * time.Second)
		for {
			all := true
			revisions := map[uint64]bool{}
			for i, state := range renewals {
				gen, rev, deadline, live := state.snapshot()
				if !live {
					t.Fatal("automatic scheduler stopped", i, gen)
				}
				if gen < 3 || deadline <= oldMax {
					all = false
				}
				if rev != 0 && revisions[rev] {
					t.Fatal("duplicate applied revision", i, rev)
				}
				revisions[rev] = true
			}
			if all {
				break
			}
			if time.Now().After(until) {
				t.Fatal("not all 30 automatic schedulers renewed twice")
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	afterRenew := splitMultiRetentionSnapshot(t, a)
	if (!automatic && afterRenew.Revision != 61) || (automatic && afterRenew.Revision < 91) {
		t.Fatal("refresh revision count", afterRenew.Revision)
	}
	logSplitMultiRetention(t, "after 30-device refresh", afterRenew)
	targets := map[int]bool{24: true, 25: true, 29: true}
	for _, i := range []int{24, 25, 29} {
		if _, err = a.revoke(time.Now(), labels[i]); err != nil {
			t.Fatal(err)
		}
		var one [1]byte
		n, e := streams[i].body.Read(one[:])
		var reset *quic.StreamError
		if n != 0 || !errors.As(e, &reset) || !reset.Remote {
			t.Fatal("target reset", i, n, e)
		}
		if e = splitMultiDeniedTLS(ctx, clients[i]); e != nil {
			t.Fatal("target new use", i, e)
		}
	}
	for i := range clients {
		if targets[i] {
			continue
		}
		digest, e := o.pulse(ids[i])
		if e != nil {
			t.Fatal(e)
		}
		got, e := io.ReadAll(streams[i].body)
		sum := sha256.Sum256(got)
		if e != nil || hex.EncodeToString(sum[:]) != digest || splitMultiWorkerStreamProof(streams[i]) != proofs[i] {
			t.Fatal("original survivor", i, e)
		}
	}
	final := splitMultiRetentionSnapshot(t, a)
	rev := final.Revision
	logSplitMultiRetention(t, "after three selective revocations", final)
	if len(o.audit()) != total || (!automatic && rev != 64) || (automatic && rev < 94) {
		t.Fatal("receipt or revision count", len(o.audit()), rev)
	}
	o.mu.Lock()
	remaining := len(o.held)
	o.mu.Unlock()
	if remaining != 0 {
		t.Fatal("origin ownership cleanup", remaining)
	}
	if automatic {
		t.Log("30 automatic schedulers, at least two verified successors per device, 27 original QUIC streams survived 3 selective revocations, 30 origin receipts")
	} else {
		t.Log("30 mTLS signed renewals, 30 unique applied revisions, 27 original QUIC streams survived expiry and 3 selective revocations, 30 origin receipts")
	}
}

func TestSplitMultiRenewalLoopbackScope(t *testing.T) {
	a, err := newSplitMultiRenewalAuthority(time.Now(), randomFixtureID(), 4, 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// No socket is opened: profile rejects the nonloopback origin before TLS/listen.
	if gateway, err := bindLiveGatewayAt(t.Context(), a.gate, netip.MustParseAddrPort("127.0.0.1:0"), tls.Certificate{}, [32]byte{}, netip.MustParseAddrPort("192.0.2.1:19081"), nil); gateway != nil || !errors.Is(err, errLiveLab) {
		if gateway != nil {
			_ = gateway.close()
		}
		t.Fatal("renewal widened origin scope", err)
	}
}

func TestSplitMultiAutomaticRenewalAckLoss(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		name := "partially_lost_ack"
		if corrupt {
			name = "invalid_ack"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 16*time.Second)
			defer cancel()
			a, err := newSplitMultiRenewalAuthority(time.Now(), randomFixtureID(), 2, 2, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
			if err != nil {
				t.Fatal(err)
			}
			pulse := make(chan byte, 1)
			originDone := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(originDone)
				w.Header().Set("Content-Length", "2")
				_, _ = io.WriteString(w, "P")
				w.(http.Flusher).Flush()
				select {
				case b := <-pulse:
					_, _ = w.Write([]byte{b})
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			}))
			defer origin.Close()
			gateway, err := bindLiveGatewayAt(ctx, a.gate, netip.MustParseAddrPort("127.0.0.1:0"), server, [32]byte(a.issuer.Public().(ed25519.PublicKey)), netip.MustParseAddrPort(origin.Listener.Addr().String()), splitTrace)
			if err != nil {
				t.Fatal(err)
			}
			defer gateway.close()
			client, err := makeLiveClient(t.TempDir(), "renew", tls.Certificate{Certificate: server.Certificate})
			if err != nil {
				t.Fatal(err)
			}
			client.ready.Endpoint = gateway.listener.Addr().String()
			code := "11111111"
			id := "00000000000000000000000000000001"
			pair := splitMultiPairForClient(t, time.Now(), a.registry.installation, client, code)
			label, err := a.submit(time.Now(), pair, splitPickup(id))
			if err != nil {
				t.Fatal(err)
			}
			if err = a.approve(time.Now(), label, code, sha256.Sum256(client.tls.Certificate[0])); err != nil {
				t.Fatal(err)
			}
			_, expiry, err := a.grantRenewalEntitlement(time.Now(), label, serviceName, 14*time.Second, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			grant, err := a.take(time.Now(), label, splitPickup(id))
			if err != nil {
				t.Fatal(err)
			}
			splitMultiSetGrant(client, a, grant, gateway.listener.Addr().String())
			active, err := splitMultiOpen(ctx, client.client, id)
			if err != nil {
				t.Fatal(err)
			}
			defer active.close()
			var b [1]byte
			if _, err = io.ReadFull(active.body, b[:]); err != nil || b[0] != 'P' {
				t.Fatal("initial bytes", err)
			}
			proof := splitMultiWorkerStreamProof(active)
			roots := x509.NewCertPool()
			roots.AddCert(client.tls.Leaf)
			handler := a.renewalHTTP()
			var mu sync.Mutex
			var first []byte
			attempts := 0
			same := false
			control := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, err := io.ReadAll(io.LimitReader(r.Body, renewalLabMaxBody+1))
				if err != nil {
					http.Error(w, "read failed", 400)
					return
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
				result := httptest.NewRecorder()
				handler.ServeHTTP(result, r)
				mu.Lock()
				attempts++
				n := attempts
				if n == 1 {
					first = append([]byte(nil), raw...)
				}
				if n == 2 {
					same = bytes.Equal(raw, first)
				}
				mu.Unlock()
				if n == 1 && result.Code == 200 {
					if corrupt {
						response := append([]byte(nil), result.Body.Bytes()...)
						response[len(response)-3] ^= 1
						_, _ = w.Write(response)
						return
					}
					// Real TLS/HTTP2 response interrupted after headers and some bytes.
					w.Header().Set("Content-Length", fmt.Sprint(result.Body.Len()))
					w.WriteHeader(200)
					_, _ = w.Write(result.Body.Bytes()[:16])
					w.(http.Flusher).Flush()
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(result.Code)
				_, _ = w.Write(result.Body.Bytes())
			}))
			control.EnableHTTP2 = true
			control.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true}
			control.StartTLS()
			defer control.Close()
			state, err := startRenewalLabClient(ctx, control.URL+"/reauthorize", server.Leaf, client.tls, client.proof, a.operator.Public().(ed25519.PublicKey), a.issuer.Public().(ed25519.PublicKey), a.registry.installation, active.peer, active.channel, grant.Grant)
			if err != nil {
				t.Fatal(err)
			}
			defer state.close()
			if corrupt {
				// Gateway really committed, but the client never obtained a valid receipt.
				select {
				case <-originDone:
				case <-time.After(time.Until(time.Unix(expiry, 0)) + time.Second):
					t.Fatal("client did not fail closed at its last verified deadline")
				}
				gen, _, _, live := state.snapshot()
				if gen != 1 || live {
					t.Fatal("corrupted ack advanced client state")
				}
				a.mu.Lock()
				applied := a.grants[label] != nil && a.grants[label].binding.Expires > expiry && a.revision >= 3
				a.mu.Unlock()
				if !applied {
					t.Fatal("test did not establish an applied successor before local cutoff")
				}
				mu.Lock()
				n := attempts
				mu.Unlock()
				if n != 1 {
					t.Fatal("invalid signed reply retried", n)
				}
				return
			}
			timer := time.NewTimer(time.Until(time.Unix(expiry, 0)) + 3*time.Second)
			defer timer.Stop()
			<-timer.C
			gen, _, deadline, live := state.snapshot()
			if gen < 3 || !live || deadline <= expiry {
				t.Fatal("client did not survive ACK loss", gen, live)
			}
			mu.Lock()
			retried := same
			mu.Unlock()
			if !retried {
				t.Fatal("retry changed signed predecessor request")
			}
			pulse <- 'Q'
			if _, err = io.ReadFull(active.body, b[:]); err != nil || b[0] != 'Q' || splitMultiWorkerStreamProof(active) != proof {
				t.Fatal("original stream did not survive", err)
			}
		})
	}
}

func TestSplitMultiRenewableCreditSlots(t *testing.T) {
	channel := randomFixtureID()
	slots := renewalLabCreditSlots{}
	slots.used[0] = true
	encoded := func(ch [16]byte, generation, epoch, slot, id uint64) []byte {
		wire, err := streamcredit.EncodePreface(ch, generation, epoch, slot, id)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	wrong := channel
	wrong[0] ^= 1
	for _, wire := range [][]byte{
		encoded(wrong, 1, 1, 1, 8),
		encoded(channel, 2, 1, 1, 8),
		encoded(channel, 1, 2, 1, 8),
		encoded(channel, 1, 1, 0, 8),
		encoded(channel, 1, 1, 48, 8),
		encoded(channel, 1, 1, 1, 12),
		append(encoded(channel, 1, 1, 1, 8), 0),
	} {
		if slots.admit(channel, 8, wire) {
			t.Fatal("invalid or stale credit accepted")
		}
	}
	var wg sync.WaitGroup
	answers := make(chan bool, 2)
	for i := range 2 {
		id := uint64(8 + 4*i)
		wire := encoded(channel, 1, 1, 1, id)
		wg.Add(1)
		go func() { defer wg.Done(); answers <- slots.admit(channel, id, wire) }()
	}
	wg.Wait()
	close(answers)
	accepted := 0
	for ok := range answers {
		if ok {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatal("same credit consumed twice or not consumed", accepted)
	}
	for slot := uint64(2); slot < renewalLabSlots; slot++ {
		id := 4 * (slot + 2)
		if !slots.admit(channel, id, encoded(channel, 1, 1, slot, id)) {
			t.Fatal("valid fresh slot denied", slot)
		}
		if slots.admit(channel, id+4, encoded(channel, 1, 1, slot, id+4)) {
			t.Fatal("slot reused on different stream", slot)
		}
	}
	if slots.admit(channel, 244, encoded(channel, 1, 2, 1, 244)) {
		t.Fatal("uncommissioned refill/epoch accepted")
	}
}

// Synthetic gate-state fault injection; no transport or application load.
// The real positive cases are exercised by the source module's joined tests.
func TestSplitMultiACPLineageRefusesUnappliedWithdrawal(t *testing.T) {
	for _, fault := range []string{"apply-not-advanced", "lease-not-cancelled", "owner-still-pinned", "floor-missing", "floor-mismatch"} {
		t.Run(fault, func(t *testing.T) {
			root := t.TempDir()
			leaseCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if fault != "lease-not-cancelled" {
				cancel()
			}
			owner, proof, device, bind := sha256.Sum256([]byte("owner")), sha256.Sum256([]byte("proof")), sha256.Sum256([]byte("leaf")), sha256.Sum256([]byte("binding"))
			prior, next := sha256.Sum256([]byte("prior")), sha256.Sum256([]byte("next"))
			req := renewalLabRequest{Installation: randomFixtureID(), Device: device, Proof: proof, Binding: bind, Service: "service.internal", Session: randomFixtureID(), Channel: randomFixtureID(), Previous: prior, Request: randomFixtureID(), Generation: 1, Seconds: 15}
			d := acpSuccessorDecision{Request: req, Owner: owner, Successor: next, Generation: 2, Revision: 2, IssuedAt: 10, Deadline: 20}
			scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
			checksum := sha256.Sum256([]byte("actual floor"))
			g := &liveLabGate{installation: req.Installation, capacity: 2, commissioned: &scope, revision: 3, floor: root, checksum: checksum, retired: map[[32]byte]bool{prior: true, next: true}, pins: map[[32]byte]liveBinding{}}
			a := &splitMultiAuthority{gate: g, renewal: &renewalLabState{leases: map[string]*renewalLabLease{}}, grants: map[string]*splitMultiAuthorization{}}
			g.renewal = a
			if _, e := g.enableWithdrawalReceipts(); e != nil {
				t.Fatal(e)
			}
			defer clear(g.withdrawalSigner)
			lease := &renewalLabLease{ctx: leaseCtx, cancel: cancel, device: device, current: prior, proof: proof, binding: bind, session: req.Session, channel: req.Channel, generation: 1}
			g.acpLineagePending = &acpLineagePreview{Decision: d, Lease: lease}
			if fault == "apply-not-advanced" {
				g.revision = 2
			}
			if fault == "owner-still-pinned" {
				g.pins[device] = liveBinding{Digest: next, ACPOwner: &owner}
			}
			if fault != "floor-missing" {
				sum := checksum
				if fault == "floor-mismatch" {
					sum[0] ^= 1
				}
				if e := os.WriteFile(filepath.Join(root, "3"), sum[:], 0600); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := g.signAppliedACPLineageWithdrawal(d); e == nil {
				t.Fatal("signed incomplete withdrawal", fault)
			}
			if g.acpLineagePending != nil {
				t.Fatal("failed signing attempt may be replayed")
			}
			if _, e := g.signAppliedACPLineageWithdrawal(d); e == nil {
				t.Fatal("consumed preview accepted")
			}
		})
	}
}

// The CI synthetic key fixture tests the gateway role boundary without an OS
// keystore. The Linux protected-host test separately reopens the actual key.
func TestSplitMultiPinnedWithdrawalSigner(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	pin := [32]byte(pub)
	scope := ingressRouteScope{"source.operator", "edge-a", "target.operator", "edge-b", "service.internal", "nbsr-roadmap-test-route", 443}
	g := &liveLabGate{capacity: 2, commissioned: &scope}
	wrong := pin
	wrong[0] ^= 1
	if _, e = g.enablePinnedWithdrawalReceipts(nil, pin); e == nil {
		t.Fatal("missing key accepted")
	}
	if _, e = g.enablePinnedWithdrawalReceipts(key, wrong); e == nil {
		t.Fatal("wrong public pin accepted")
	}
	bad := append(ed25519.PrivateKey(nil), key...)
	bad[0] ^= 1
	if _, e = g.enablePinnedWithdrawalReceipts(bad, pin); e == nil {
		t.Fatal("mismatched seed accepted")
	}
	clear(bad)
	if _, e = g.enablePinnedWithdrawalReceipts(key, pin); e != nil {
		t.Fatal(e)
	}
	clear(key)
	defer clear(g.withdrawalSigner)
	msg := []byte("isolated key ownership proof")
	if !ed25519.Verify(pub, msg, ed25519.Sign(g.withdrawalSigner, msg)) {
		t.Fatal("gate did not own protected signer copy")
	}
	otherPub, other, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(other)
	if _, e = g.enablePinnedWithdrawalReceipts(other, [32]byte(otherPub)); e == nil {
		t.Fatal("signer overwritten")
	}
}

// Read-only instrumentation of the existing bounded synthetic fixtures. Floor
// logical payload bytes are not allocated filesystem block usage. The digest
// covers exact observed filenames, sizes, modification times and payloads;
// it is not a kernel write syscall trace and is never logged.
type splitMultiRetentionObservation struct {
	Revision                                uint64
	FloorFiles                              int
	FloorBytes                              int64
	UsedGrants, UsedRequests, Retired, Pins int
	FloorFingerprint                        [32]byte
}

func splitMultiRetentionSnapshot(t *testing.T, a *splitMultiAuthority) splitMultiRetentionObservation {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	o := splitMultiRetentionObservation{Revision: a.revision, UsedGrants: len(a.renewal.usedGrants)}
	for _, lease := range a.renewal.leases {
		o.UsedRequests += len(lease.usedRequests)
	}
	a.gate.mu.Lock()
	o.Retired = len(a.gate.retired)
	o.Pins = len(a.gate.pins)
	same := a.gate.revision == o.Revision
	dir := a.gate.floor
	a.gate.mu.Unlock()
	if !same {
		t.Fatal("disagreeing fixture revisions")
	}
	rows, e := os.ReadDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	o.FloorFiles = len(rows)
	h := sha256.New()
	for _, row := range rows {
		st, e := row.Info()
		if e != nil || !st.Mode().IsRegular() || st.Size() != 32 {
			t.Fatal("unexpected floor marker", e)
		}
		raw, e := os.ReadFile(filepath.Join(dir, row.Name()))
		if e != nil || len(raw) != 32 {
			t.Fatal("unexpected marker payload", e)
		}
		o.FloorBytes += st.Size()
		fmt.Fprintf(h, "%s:%d:%d;", row.Name(), st.Size(), st.ModTime().UnixNano())
		h.Write(raw)
	}
	copy(o.FloorFingerprint[:], h.Sum(nil))
	if uint64(o.FloorFiles) != o.Revision || o.FloorBytes != int64(o.FloorFiles)*32 {
		t.Fatal("fixture retained floor not contiguous")
	}
	return o
}
func logSplitMultiRetention(t *testing.T, stage string, o splitMultiRetentionObservation) {
	t.Helper()
	t.Logf("retention %s: revision=%d floor_files=%d logical_floor_bytes=%d used_grants=%d live_lease_used_requests=%d retired=%d current_pins=%d", stage, o.Revision, o.FloorFiles, o.FloorBytes, o.UsedGrants, o.UsedRequests, o.Retired, o.Pins)
}
