package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOriginConnectorRejectsWrongRequestBeforeResolution(t *testing.T) {
	for _, request := range []string{"GET / HTTP/1.1\r\nHost: wrong:8080\r\n\r\n", "POST / HTTP/1.1\r\nHost: service-a.nbsr.test:8080\r\n\r\n"} {
		resolver := &fakeResolver{}
		var output bytes.Buffer
		if err := run(context.Background(), bytes.NewBufferString(request), &output, "172.30.0.0/24", resolver, &net.Dialer{}); err == nil {
			t.Fatal("invalid request accepted")
		}
		if resolver.calls != 0 || output.Len() != 0 {
			t.Fatal("rejected input reached resolution or output")
		}
	}
}

type fakeResolver struct {
	calls   int
	results []net.IPAddr
}

func (r *fakeResolver) LookupIPAddr(ctx context.Context, name string) ([]net.IPAddr, error) {
	r.calls++
	if name != "private-origin" {
		panic("alternate origin name")
	}
	return r.results, nil
}

func TestOriginConnectorRejectsAmbiguousOrOutsideSubnet(t *testing.T) {
	for _, results := range [][]net.IPAddr{{}, {{IP: net.ParseIP("192.0.2.1")}}, {{IP: net.ParseIP("172.30.0.2")}, {IP: net.ParseIP("172.30.0.3")}}} {
		resolver := &fakeResolver{results: results}
		var output bytes.Buffer
		err := run(context.Background(), bytes.NewBufferString("GET / HTTP/1.1\r\nHost: service-a.nbsr.test:8080\r\n\r\n"), &output, "172.30.0.0/24", resolver, &net.Dialer{})
		if err == nil || output.Len() != 0 || resolver.calls != 1 {
			t.Fatal("ambiguous or out-of-subnet origin accepted")
		}
	}
}

type recordingOrigin struct {
	name, network, address string
	lookups, dials         int
	peer                   chan net.Conn
}

func (o *recordingOrigin) LookupIPAddr(_ context.Context, name string) ([]net.IPAddr, error) {
	o.lookups++
	o.name = name
	return []net.IPAddr{{IP: net.ParseIP("10.42.0.7")}}, nil
}

func (o *recordingOrigin) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	o.dials++
	o.network, o.address = network, address
	client, server := net.Pipe()
	o.peer <- server
	return client, nil
}

func TestOriginConnectorConfiguredPrivateTarget(t *testing.T) {
	for _, row := range []struct{ name, host, backend, port string }{
		{"legacy", "service-a.nbsr.test:8080", "private-origin", "8080"},
		{"configured", "reports.private.example:8080", "reports-backend", "9000"},
	} {
		t.Run(row.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			request := "GET / HTTP/1.1\r\nHost: " + row.host + "\r\n\r\n"
			response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
			o := &recordingOrigin{peer: make(chan net.Conn, 1)}
			done := make(chan error, 1)
			go func() {
				select {
				case c := <-o.peer:
					defer c.Close()
					buf := make([]byte, len(request))
					if _, err := io.ReadFull(c, buf); err != nil || string(buf) != request {
						done <- fmt.Errorf("request mismatch")
						return
					}
					_, err := io.WriteString(c, response)
					done <- err
				case <-ctx.Done():
					done <- ctx.Err()
				}
			}()
			var out bytes.Buffer
			raw := legacyConfig
			if row.name == "configured" {
				raw = configured
			}
			cfg, err := parseOriginConfig([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			err = runConfigured(ctx, bytes.NewBufferString(request), &out, cfg, o, o)
			if err != nil {
				cancel()
				<-done
				t.Fatalf("run: %v, lookups=%d dials=%d output=%d", err, o.lookups, o.dials, out.Len())
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if o.lookups != 1 || o.dials != 1 || o.name != row.backend || o.network != "tcp4" || o.address != "10.42.0.7:"+row.port || out.String() != response {
				t.Fatal("target or response mismatch")
			}
		})
	}
}

const legacyConfig = `{"schema":"nbsr-isp-origin-config-v1","private_cidr":"10.42.0.0/24"}`
const configured = `{"schema":"nbsr-origin-config-v2","private_cidr":"10.42.0.0/24","service_authority":"reports.private.example:8080","origin_host":"reports-backend","origin_port":9000}`

func TestOriginConnectorRejectsInvalidConfiguration(t *testing.T) {
	for _, raw := range []string{
		"", "null", "[]", configured + "{}", configured + strings.Repeat(" ", 1025),
		strings.Replace(configured, "{", `{"schema":"nbsr-origin-config-v2",`, 1),
		strings.Replace(configured, "{", `{"extra":true,`, 1),
		strings.Replace(configured, "schema", "Schema", 1),
		strings.Replace(configured, "nbsr-origin-config-v2", "nbsr-isp-origin-config-v1", 1),
		strings.Replace(legacyConfig, "nbsr-isp-origin-config-v1", "nbsr-origin-config-v2", 1),
		strings.Replace(configured, `,"origin_port":9000`, "", 1),
		strings.Replace(configured, `"origin_host":"reports-backend",`, "", 1),
		strings.Replace(configured, "10.42.0.0/24", "10.42.0.1/24", 1),
		strings.Replace(configured, "10.42.0.0/24", "192.0.2.0/24", 1),
		strings.Replace(configured, "10.42.0.0/24", "10.0.0.0/7", 1),
		strings.Replace(configured, "10.42.0.0/24", "fd00::/64", 1),
	} {
		if _, err := parseOriginConfig([]byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	for key, values := range map[string][]string{
		"9000":                    {"0", "65536", "null", "1.5", `"80"`},
		"8080":                    {"080", "0", "65536", "-1", "80/path"},
		"reports.private.example": {"example.", "Mixed", "user@host", "http://host", "10.1.1.1", "[host]"},
		"reports-backend":         {"-x", "x-", "x..y", "10.0.0.1", "example.", "a/b", "x:9", strings.Repeat("x", 64), strings.Repeat("abc.", 64) + "x"},
	} {
		for _, value := range values {
			if _, err := parseOriginConfig([]byte(strings.Replace(configured, key, value, 1))); err == nil {
				t.Errorf("accepted %s=%q", key, value)
			}
		}
	}
}

const originRequest = "GET / HTTP/1.1\r\nHost: service-a.nbsr.test:8080\r\n\r\n"

func TestOriginConnectorRejectsBeforeDial(t *testing.T) {
	for _, raw := range []string{
		strings.Replace(originRequest, "/ ", "/path ", 1),
		strings.Replace(originRequest, "8080", "8081", 1),
		strings.Replace(originRequest, "\r\n\r\n", "\r\nContent-Length: 0\r\n\r\n", 1),
		strings.Replace(originRequest, "\r\n\r\n", "\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 1),
		"GET / HTTP/1.0\r\nHost: service-a.nbsr.test:8080\r\nTransfer-Encoding: chunked\r\n\r\n",
		originRequest + "x", originRequest + originRequest, strings.Repeat("a", 4097),
	} {
		r := &fakeResolver{}
		d := &recordingOrigin{peer: make(chan net.Conn, 1)}
		var out bytes.Buffer
		if run(context.Background(), strings.NewReader(raw), &out, "10.42.0.0/24", r, d) == nil || r.calls != 0 || d.dials != 0 || out.Len() != 0 {
			t.Fatal("invalid request reached origin")
		}
	}
	ip := net.IPAddr{IP: net.ParseIP("10.42.0.7")}
	for _, answers := range [][]net.IPAddr{nil, {ip, ip}, {{IP: net.ParseIP("10.42.1.1")}}, {{IP: ip.IP, Zone: "eth0"}}, {{IP: net.ParseIP("::1")}}} {
		r := &fakeResolver{results: answers}
		d := &recordingOrigin{peer: make(chan net.Conn, 1)}
		var out bytes.Buffer
		if run(context.Background(), strings.NewReader(originRequest), &out, "10.42.0.0/24", r, d) == nil || r.calls != 1 || d.dials != 0 || out.Len() != 0 {
			t.Fatal("invalid resolution reached dial")
		}
	}
}

func TestOriginConnectorBoundedResponse(t *testing.T) {
	for _, name := range []string{"oversized", "incomplete", "trailing", "ignored-transfer", "conflicting-framing", "non-200", "cancel", "timeout"} {
		t.Run(name, func(t *testing.T) {
			duration := 2 * time.Second
			if name == "timeout" {
				duration = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			o := &recordingOrigin{peer: make(chan net.Conn, 1)}
			var out bytes.Buffer
			done := make(chan error, 1)
			go func() { done <- run(ctx, strings.NewReader(originRequest), &out, "10.42.0.0/24", o, o) }()
			var peer net.Conn
			select {
			case peer = <-o.peer:
			case <-ctx.Done():
				t.Fatal("missing dial")
			}
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(peer, make([]byte, len(originRequest))); err != nil {
				t.Fatal(err)
			}
			if name == "cancel" {
				cancel()
			} else if name != "timeout" {
				response := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
				switch name {
				case "oversized":
					response += strings.Repeat("x", 4097-len(response))
				case "trailing":
					response += "x"
				case "incomplete":
					response = response[:len(response)-1]
				case "ignored-transfer":
					response = "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nOK"
				case "conflicting-framing":
					response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\nOK\r\n0\r\n\r\n"
				case "non-200":
					response = strings.Replace(response, "200", "403", 1)
				}
				if _, err := io.WriteString(peer, response); err != nil {
					t.Fatal(err)
				}
				peer.Close()
			}
			select {
			case err := <-done:
				if err == nil || out.Len() != 0 || o.dials != 1 {
					t.Fatal("invalid origin response escaped")
				}
			case <-time.After(time.Second):
				t.Fatal("unbounded origin operation")
			}
			if name == "cancel" || name == "timeout" {
				if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal("connection not closed", err)
				}
			}
		})
	}
}
