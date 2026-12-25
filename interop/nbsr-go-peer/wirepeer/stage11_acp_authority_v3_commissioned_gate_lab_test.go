//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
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
)

func TestAuthorityV3CommissionedActualGate(t *testing.T) {
	for target := 0; target < 2; target++ {
		t.Run(fmt.Sprint(target), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			p, gkey, source, operator, floor := commissionedSignedFixture(t, 2)
			ip, issuer, e := ed25519.GenerateKey(rand.Reader)
			if e != nil {
				t.Fatal(e)
			}
			p.Issuer = [32]byte(ip)
			p.Installation = randomFixtureID()
			scope := (ingressPolicy{}).routeScope()
			p.Service = scope.service
			p.GatewayScope = coldScopeDigest(scope)
			p.Policy = sha256.Sum256([]byte("stage11-ingress-policy"))
			op := operator.Public().(ed25519.PublicKey)
			store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
			gate := &liveLabGate{installation: p.Installation, operator: op, capacity: 2, commissioned: &scope, authorityV3Renewal: &authorityV3RenewableGate{Store: store, Profile: p, Key: gkey}}
			server, e := fixtureLeafUntil(scope.destinationEdge, x509.ExtKeyUsageServerAuth, 4*time.Minute)
			if e != nil {
				t.Fatal(e)
			}
			id := func(i int) string { return fmt.Sprintf("%032x", i+1) }
			seen := map[string]int{}
			var mu sync.Mutex
			release := make(chan struct{})
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				x := r.Header.Get("X-NBSR-Lab-Request-ID")
				mu.Lock()
				seen[x]++
				mu.Unlock()
				w.Header().Set("Content-Length", "34")
				_, _ = io.WriteString(w, "P"+x)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, "Q")
				case <-r.Context().Done():
				case <-ctx.Done():
				}
			}))
			defer origin.Close()
			gateway, e := bindLiveGatewayAt(ctx, gate, netip.MustParseAddrPort("127.0.0.1:0"), server, p.Issuer, netip.MustParseAddrPort(origin.Listener.Addr().String()), func(r *http.Request) (string, bool) {
				x := r.Header.Get("X-NBSR-Lab-Request-ID")
				return x, x == id(0) || x == id(1) || x == id(2)
			})
			if e != nil {
				t.Fatal(e)
			}
			defer gateway.close()
			clients := make([]*liveClientFixture, 2)
			artifacts := make([]authorityV3LiveArtifact, 2)
			rows := make([]authorityV3Row, 2)
			issuedAt := make([]int64, 2)
			for i := range clients {
				c, e := makeLiveClientForScope(ownedWirepeerTestDir(t), fmt.Sprintf("commissioned-%d", i), server, 4*time.Minute, scope)
				if e != nil {
					t.Fatal(e)
				}
				clients[i] = c
				b, e := c.makeGrant(gateway.listener.Addr().String(), issuer)
				if e != nil {
					t.Fatal(e)
				}
				owner := p.WideOwners[i]
				b.ACPOwner = &owner
				art := c.client.Transport.wire
				verified, e := verifyACPCandidate(art, ip, scope, p.Policy, b.Proof, time.Now())
				if e != nil {
					t.Fatal(e)
				}
				b.Expires = int64(verified.ExpiresAt)
				issuedAt[i] = int64(verified.NotBefore)
				rows[i] = authorityV3Row{Owner: owner, Device: sha256.Sum256(b.Leaf), Proof: b.Proof, Current: b.Digest, Generation: 1, Deadline: b.Expires, HardDeadline: c.tls.Leaf.NotAfter.Unix()}
				artifacts[i] = authorityV3LiveArtifact{Binding: b, Grant: art}
				if !sharedACPDenied(ctx, c) {
					t.Fatal("uncommissioned TLS admitted")
				}
			}
			roster, e := signAuthorityV3Commission(p, floor(1), source)
			if e != nil {
				t.Fatal(e)
			}
			pin, e := store.provisionCommissioned(p, roster, floor(1), gkey)
			if e != nil {
				t.Fatal(e)
			}
			if e = gate.installAuthorityV3Commissioned(store, p, pin); e != nil {
				t.Fatal(e)
			}
			if !authorityV3RefillEnabled(p) {
				t.Fatal("commissioned profile silently selects old transport")
			}
			for _, c := range clients {
				if !sharedACPDenied(ctx, c) {
					t.Fatal("roster alone grants TLS")
				}
			}
			newGrant := func(i int, rev uint64) authorityV3FirstGrant {
				t.Helper()
				gate.mu.Lock()
				current := gate.authorityV3Live
				gate.mu.Unlock()
				v, e := signAuthorityV3FirstGrant(p, current.Pin, current.State, rows[i], floor(rev), issuedAt[i], rows[i].HardDeadline, source)
				if e != nil {
					t.Fatal(e)
				}
				return v
			}
			first := 1 - target
			a := newGrant(first, 2)
			badArtifact := artifacts[first]
			badArtifact.Grant = append([]byte(nil), badArtifact.Grant...)
			badArtifact.Grant[len(badArtifact.Grant)-1] ^= 1
			if e = gate.issueAuthorityV3Commissioned(a, floor(2), badArtifact); e == nil {
				t.Fatal("tampered grant admitted")
			}
			if _, e = store.read(p, pin); e != nil {
				t.Fatal("tamper changed head")
			}
			if e = gate.issueAuthorityV3Commissioned(a, floor(2), artifacts[target]); e == nil {
				t.Fatal("cross-client artifact admitted")
			}
			if e = gate.issueAuthorityV3Commissioned(a, floor(2), artifacts[first]); e != nil {
				t.Fatal(e)
			}
			if !sharedACPDenied(ctx, clients[target]) {
				t.Fatal("ungranted sibling TLS admitted")
			}
			if e = gate.issueAuthorityV3Commissioned(a, floor(2), artifacts[first]); e == nil {
				t.Fatal("duplicate issuance")
			}
			streams := make([]*splitMultiActiveStream, 2)
			open := func(i int) {
				t.Helper()
				s, e := splitMultiOpen(ctx, clients[i].client, id(i))
				if e != nil {
					t.Fatal(e)
				}
				streams[i] = s
				var marker [1]byte
				if _, e = io.ReadFull(s.body, marker[:]); e != nil || marker[0] != 'P' || stream64ReadID(s.body, id(i)) != nil {
					t.Fatal("origin bytes", e)
				}
			}
			open(first)
			defer streams[first].close()
			beforeID := streams[first].stream.StreamID()
			beforeSession := streams[first].peer.config.SessionID
			beforeChannel := streams[first].channel.ChannelID()
			b := newGrant(target, 3)
			fault := filepath.Join(store.Dir, "fixture-fault")
			if e = os.WriteFile(fault, []byte("synthetic"), 0600); e != nil {
				t.Fatal(e)
			}
			if e = gate.issueAuthorityV3Commissioned(b, floor(3), artifacts[target]); e == nil {
				t.Fatal("failed durable write activated recipient")
			}
			if !sharedACPDenied(ctx, clients[target]) {
				t.Fatal("failed durable write admitted TLS")
			}
			if !gate.authorityV3FreshUse(rows[first].Current) {
				t.Fatal("failed sibling write disturbed original grant")
			}
			if e = os.Remove(fault); e != nil {
				t.Fatal(e)
			}
			if e = gate.issueAuthorityV3Commissioned(b, floor(3), artifacts[target]); e != nil {
				t.Fatal(e)
			}
			open(target)
			defer streams[target].close()
			gate.mu.Lock()
			current := gate.authorityV3Live
			gate.mu.Unlock()
			row := current.State.rows()[target]
			term, e := signAuthorityV3Terminal(p, current.Pin, row, current.State.Revision+1, operator)
			if e != nil {
				t.Fatal(e)
			}
			if e = gate.revokeAuthorityV3(term); e != nil {
				t.Fatal(e)
			}
			var marker [1]byte
			n, e := streams[target].body.Read(marker[:])
			var reset *quic.StreamError
			if n != 0 || !errors.As(e, &reset) || !reset.Remote {
				t.Fatal("explicit target reset required", e)
			}
			if !sharedACPDenied(ctx, clients[target]) {
				t.Fatal("revoked TLS admitted")
			}
			if e = stream64Denied(ctx, streams[target].channel, 1, 1, streams[target].channel.ChannelID()); e != nil {
				t.Fatal(e)
			}
			sibling := streams[first]
			fresh, e := stream64Open(ctx, sibling.channel, 1, scope.service, id(2))
			if e != nil {
				t.Fatal(e)
			}
			defer fresh.body.Close()
			if fresh.raw.StreamID() == beforeID || sibling.stream.StreamID() != beforeID || sibling.peer.config.SessionID != beforeSession || sibling.channel.ChannelID() != beforeChannel {
				t.Fatal("session continuity")
			}
			close(release)
			for _, body := range []io.ReadCloser{sibling.body, fresh.body} {
				got, e := io.ReadAll(body)
				if e != nil || string(got) != "Q" {
					t.Fatal("sibling original/fresh continuity", e, string(got))
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if len(seen) != 3 || seen[id(0)] != 1 || seen[id(1)] != 1 || seen[id(2)] != 1 {
				t.Fatal("origin receipt correlation", seen)
			}
			gate.mu.Lock()
			final := gate.authorityV3Live
			gate.mu.Unlock()
			if final.State.Revision != 6 || !final.State.rows()[target].Terminal || final.State.rows()[first].Terminal {
				t.Fatal("independent durable result")
			}
			// Cold reinstallation of an already-issued head is not recovery.
			cold := &liveLabGate{installation: p.Installation, operator: op, capacity: 2, commissioned: &scope, authorityV3Renewal: &authorityV3RenewableGate{Store: store, Profile: p, Key: gkey}}
			if e = cold.installAuthorityV3Commissioned(store, p, final.Pin); e == nil {
				t.Fatal("cold active authorization restored")
			}
			t.Log("one gateway; roster denied both, first grant admitted only owner, independent second grant, explicit target reset/new TLS+credit denial, sibling original and new stream, 3 exact origins, cold reinstallation denied")
		})
	}
}
