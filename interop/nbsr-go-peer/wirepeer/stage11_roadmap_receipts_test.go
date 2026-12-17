//go:build connector_development && stage6_quic && stage11_quic

package wirepeer

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
	"nbsr.local/interop/nbsr-go-peer/internal/core"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

func TestRoadmapStage11AdmissionReceipts(t *testing.T) {
	python, root := os.Getenv("NBSR_ROADMAP_PYTHON"), os.Getenv("NBSR_ROADMAP_ROOT")
	if python == "" || root == "" {
		t.Skip("explicit local Stage 11 integration only")
	}
	cases := []string{"valid-before", "missing-grant", "wrong-workload", "at-expiry", "valid-after"}
	var hits [5]atomic.Int32
	var unexpected atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i, name := range cases {
			if r.URL.Path == "/"+name {
				hits[i].Add(1)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		unexpected.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer app.Close()
	for i, name := range cases {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			policy, wire, err := issueRoadmapCLI(t, ctx, t.TempDir(), python, root, pub)
			if err != nil {
				t.Fatal(err)
			}
			if name == "wrong-workload" {
				pub, key, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				policy.proof = pub
			}
			if name == "at-expiry" {
				policy.now += 30
			}
			accepted := name == "valid-before" || name == "valid-after"
			if err := exerciseRoadmapAdmission(ctx, policy, wire, pub, key, name, accepted, app); err != nil {
				t.Fatal(err)
			}
			want := int32(0)
			if accepted {
				want = 1
			}
			if hits[i].Load() != want {
				t.Fatalf("app requests: got %d want %d", hits[i].Load(), want)
			}
			decision := "reject"
			if accepted {
				decision = "accept"
			}
			t.Logf("case=%s gateway=%s app_requests=%d", name, decision, hits[i].Load())
		})
	}
	if unexpected.Load() != 0 {
		t.Fatal("unexpected app receipt")
	}
	for i, name := range cases {
		want := int32(0)
		if i == 0 || i == len(cases)-1 {
			want = 1
		}
		if hits[i].Load() != want {
			t.Errorf("final case=%s app_requests=%d want=%d", name, hits[i].Load(), want)
		}
	}
	if !t.Failed() {
		t.Log("opening and closing controls both reached the same mock app")
	}
}

func exerciseRoadmapAdmission(ctx context.Context, policy ingressPolicy, wire []byte, pub ed25519.PublicKey, key ed25519.PrivateKey, name string, accepted bool, app *httptest.Server) error {
	server, err := fixtureLeaf(ingressName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	client, err := fixtureLeaf(clientName, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	clientRoots, serverRoots := x509.NewCertPool(), x509.NewCertPool()
	clientRoots.AddCert(client.Leaf)
	serverRoots.AddCert(server.Leaf)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN},
		Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, SessionTicketsDisabled: true,
	}, &quic.Config{Versions: []quic.Version{quic.Version1}, MaxIncomingStreams: 2})
	if err != nil {
		return err
	}
	defer listener.Close()
	result := make(chan error, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			result <- err
			return
		}
		defer conn.CloseWithError(0, "")
		edge, err := policy.accept(ctx, conn)
		if err != nil {
			result <- err
			return
		}
		var payload [1]byte
		if _, err = io.ReadFull(edge, payload[:]); err != nil {
			result <- err
			return
		}
		if payload[0] != 1 {
			result <- errors.New("bad mock request marker")
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, app.URL+"/"+name, nil)
		if err != nil {
			result <- err
			return
		}
		resp, err := app.Client().Do(req)
		if err != nil {
			result <- err
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			result <- errors.New("mock app did not accept control")
			return
		}
		result <- nil
	}()
	conn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{ALPN}, ServerName: ingressName,
		Certificates: []tls.Certificate{client}, RootCAs: serverRoots,
	}, &quic.Config{Versions: []quic.Version{quic.Version1}})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	deadline, _ := ctx.Deadline()
	ctrl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if err := ctrl.SetDeadline(deadline); err != nil {
		return err
	}
	session := &TransportSession{config: TransportSessionConfig{
		SessionID: randomFixtureID(), HelloRequestID: randomFixtureID(), ClientNonce: [32]byte{},
		SourceOperator: "workload.operator", SourceEdge: clientName, DestinationOperator: "source.operator",
		DestinationEdge: ingressName, ProofPublicKey: [32]byte(pub), NowUnix: policy.now,
	}}
	if _, err := rand.Read(session.config.ClientNonce[:]); err != nil {
		return err
	}
	if err := writeIngress(ctrl, buildClientHello(session.config)); err != nil {
		return err
	}
	hello, err := readIngress(ctrl)
	if err != nil {
		return err
	}
	if err := validateEdgeHello(session.config, hello); err != nil {
		return err
	}
	copy(session.edgeNonce[:], bytesValue(hello.Body[4]))
	channel := randomFixtureID()
	open, _, err := buildRouteOpen(ctx, session, ServiceChannelConfig{
		RequestID: randomFixtureID(), ChannelID: channel, ExactRouteGrant: wire,
		IssuerPublicKey: [32]byte(policy.issuer), IssuerKID: []byte("stage11-fixture"), OpenedAt: policy.now,
		SignProof: func(_ context.Context, raw []byte) ([]byte, error) { return ed25519.Sign(key, raw), nil },
	})
	if err != nil {
		return err
	}
	if name == "missing-grant" {
		// Local schema conformance: the standard writer refuses a missing required field.
		delete(open.Body, 2)
		raw, err := cbor.Encode(map[uint64]any{0: open.ProtocolVersion, 1: uint64(open.MessageType),
			2: open.RequestID[:], 3: open.SessionID[:], 4: open.Sequence, 5: open.Body})
		if err != nil {
			return err
		}
		frame, err := core.EncodeControlFrame(raw)
		if err != nil {
			return err
		}
		if _, err := ctrl.Write(frame); err != nil {
			return err
		}
	} else if err := writeIngress(ctrl, open); err != nil {
		return err
	}
	if accepted {
		reply, err := readIngress(ctrl)
		if err != nil {
			return err
		}
		if reply.MessageType != RouteAccept || reply.RequestID != open.RequestID {
			return errors.New("valid control did not get matching ROUTE_ACCEPT")
		}
		data, err := conn.OpenStreamSync(ctx)
		if err != nil {
			return err
		}
		if err := data.SetDeadline(deadline); err != nil {
			return err
		}
		preface, err := streamcredit.EncodePreface(channel, 1, 1, 0, 4)
		if err != nil {
			return err
		}
		if _, err = data.Write(preface); err != nil {
			return err
		}
		var ack [1]byte
		if _, err := io.ReadFull(data, ack[:]); err != nil {
			return err
		}
		if ack[0] != 0 {
			return errors.New("invalid stream acknowledgement")
		}
		if _, err := data.Write([]byte{1}); err != nil {
			return err
		}
	}
	select {
	case err := <-result:
		if !accepted {
			wantRejected := errors.Is(err, errIngress)
			if name == "missing-grant" {
				// The gateway frame decoder rejects the required field before policy runs.
				wantRejected = err != nil && err.Error() == "body has missing or unknown keys"
			}
			if !wantRejected {
				return errors.New("negative case did not receive explicit gateway rejection")
			}
			return nil
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
