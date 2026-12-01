//go:build connector_development

package connector

// Opt-in composed control trial. Gateway authority is verified by Rust; this
// side pins its fixture gateway, not a production gateway authority policy.
import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"nbsr.local/interop/nbsr-go-peer/internal/cbor"
	"net"
	"os"
	"testing"
	"time"
)

type stage3GatewayFixture struct {
	expected [32]byte
	template map[uint64]any
	now      uint64
}

func (a stage3GatewayFixture) Check(p Peer, e Envelope, now uint64) (uint64, error) {
	if p.Identity() != a.expected || p.Protocol() != ALPN || now != a.now || e.Kind != Request {
		return 0, ErrInvalid
	}
	for _, k := range []uint64{0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14} {
		x, _ := cbor.Encode(a.template[k])
		y, _ := cbor.Encode(e.Body[k])
		if !bytes.Equal(x, y) {
			return 0, ErrInvalid
		}
	}
	return now + 24, nil
}
func TestStage3ComposedProcess(t *testing.T) {
	if os.Getenv("NBSR_CONNECTOR_STAGE3") != "1" {
		t.Skip("explicit composed fixture worker")
	}
	var cfg struct {
		loopConfig
		Now uint64
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 128*1024))
	if decoder.Decode(&cfg) != nil {
		t.Fatal("private fixture input")
	}
	if cfg.Case == "reconnect-after-expiry" {
		runStage4Reconnect(t, decoder, cfg.loopConfig, cfg.Now)
		return
	}
	allowed := map[string]bool{"allow": true, "proof-clock-loss": true, "renew-clock-loss": true, "bad_exporter": true, "r2-controller": true, "r2-normal": true, "r2-emergency": true}
	if !allowed[cfg.Case] || cfg.Now != 1750000100 {
		t.Fatal("unselected fixture")
	}
	pin, err := stage3Endpoint(cfg.Endpoint, os.Getenv("NBSR_STAGE3_TWO_VM") == "1")
	if err != nil || os.Getenv("NBSR_CONNECTOR_DOCKER_ENDPOINT") != "" {
		t.Fatal("endpoint scope")
	}
	if pin != "" {
		if os.Setenv("NBSR_CONNECTOR_DOCKER_ENDPOINT", pin) != nil {
			t.Fatal("endpoint pin")
		}
	}
	p, err := loopDial(cfg.loopConfig)
	if err != nil {
		t.Fatal("dial failed")
	}
	defer p.Close()
	env, err := Decode(ALPN, cfg.Request)
	if err != nil {
		t.Fatal("request")
	}
	expected := sha256.Sum256(cfg.ServerKey)
	clock := &fixtureClock{now: cfg.Now}
	c, err := NewCoordinator(clock, stage3GatewayFixture{expected, env.Body, cfg.Now}, expected, env.SessionID, env.Body)
	if err != nil || c.Connect(loopDialer{p}) != nil {
		t.Fatal("coordinator")
	}
	err = c.Begin(env.Body)
	initialNegative := cfg.Case == "proof-clock-loss" || cfg.Case == "bad_exporter"
	if initialNegative {
		if err == nil || c.Owner() != nil {
			t.Fatal("negative accepted")
		}
	} else {
		if err != nil || c.Owner() == nil {
			t.Fatal("registration failed")
		}
		before := *c.Owner()
		body := env.Body
		body[1] = "renew"
		body[15] = before.Digest[:]
		err = c.Begin(body)
		if cfg.Case == "allow" {
			if err != nil || c.Owner() == nil || c.Owner().Registration != before.Registration {
				t.Fatal("renewal failed")
			}
		} else if err == nil {
			t.Fatal("denied renewal accepted")
		}
	}
	if cfg.Case == "allow" {
		if p.stream.Close() != nil {
			t.Fatal("FIN")
		}
		select {
		case <-p.conn.Context().Done():
		case <-time.After(5 * time.Second):
			t.Fatal("gateway close")
		}
	}
	if c.Close() != nil || c.Owner() != nil || !p.closed {
		t.Fatal("cleanup unconfirmed")
	}
	fmt.Println("STAGE3_CONNECTOR_PASS owner_count=0 socket_released=true gateway_policy=supplied_fixture")
}

func stage3Endpoint(endpoint string, vm bool) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || port == "" {
		return "", ErrInvalid
	}
	if vm {
		if host != "10.77.0.1" {
			return "", ErrInvalid
		}
		return endpoint, nil
	}
	if host != "127.0.0.1" {
		return "", ErrInvalid
	}
	return "", nil
}
func TestStage3EndpointSelection(t *testing.T) {
	for _, row := range []struct {
		endpoint string
		vm, ok   bool
	}{{"127.0.0.1:12345", false, true}, {"10.77.0.1:12345", true, true}, {"10.77.0.2:12345", true, false}, {"10.77.0.1:12345", false, false}, {"example.com:12345", true, false}, {"127.0.0.1:12345", true, false}} {
		_, err := stage3Endpoint(row.endpoint, row.vm)
		if (err == nil) != row.ok {
			t.Fatalf("endpoint scope case failed")
		}
	}
}

func TestStage3VMSocketBinding(t *testing.T) {
	t.Setenv("NBSR_STAGE3_TWO_VM", "1")
	t.Setenv("NBSR_CONNECTOR_DOCKER_ENDPOINT", "10.77.0.1:12345")
	_, local, err := loopSocketAddresses("10.77.0.1:12345")
	if err != nil || !local.Equal(net.IPv4(10, 77, 0, 2)) {
		t.Fatal("VM worker must bind the selected client interface")
	}
	t.Setenv("NBSR_CONNECTOR_DOCKER_ENDPOINT", "10.77.0.3:12345")
	if _, _, err = loopSocketAddresses("10.77.0.3:12345"); err == nil {
		t.Fatal("wrong VM")
	}
}
