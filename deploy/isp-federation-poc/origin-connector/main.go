package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const originName = "private-origin"
const originPort = "8080"
const maximumBytes = 4096

type resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}
type dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

type originConfig struct {
	prefix                netip.Prefix
	authority, host, port string
}

var invalidConfig = errors.New("invalid origin configuration")
var dnsLabel = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

func validName(name string) bool {
	if len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return true
}

func (c originConfig) valid() bool {
	addr := c.prefix.Addr()
	if !addr.Is4() || !addr.IsPrivate() || c.prefix != c.prefix.Masked() || c.prefix.Bits() < 8 {
		return false
	}
	host, port, err := net.SplitHostPort(c.authority)
	if err != nil || !validName(host) || c.authority != host+":"+port || !validName(c.host) {
		return false
	}
	for _, v := range []string{port, c.port} {
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil || n == 0 || strconv.FormatUint(n, 10) != v {
			return false
		}
	}
	return true
}

func legacyOrigin(cidr string) (originConfig, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil || prefix.String() != cidr {
		return originConfig{}, invalidConfig
	}
	c := originConfig{prefix, "service-a.nbsr.test:8080", originName, originPort}
	if !c.valid() {
		return originConfig{}, invalidConfig
	}
	return c, nil
}

func parseOriginConfig(raw []byte) (originConfig, error) {
	if len(raw) > 1024 {
		return originConfig{}, invalidConfig
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return originConfig{}, invalidConfig
	}
	fields := make(map[string]string)
	var port uint16
	for dec.More() {
		key, err := dec.Token()
		k, ok := key.(string)
		if err != nil || !ok {
			return originConfig{}, invalidConfig
		}
		if _, exists := fields[k]; exists {
			return originConfig{}, invalidConfig
		}
		var value string
		switch k {
		case "schema", "private_cidr", "service_authority", "origin_host":
			if dec.Decode(&value) != nil || value == "" {
				return originConfig{}, invalidConfig
			}
		case "origin_port":
			if dec.Decode(&port) != nil || port == 0 {
				return originConfig{}, invalidConfig
			}
			value = strconv.Itoa(int(port))
		default:
			return originConfig{}, invalidConfig
		}
		fields[k] = value
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || dec.Decode(new(any)) != io.EOF {
		return originConfig{}, invalidConfig
	}
	c, err := legacyOrigin(fields["private_cidr"])
	if err != nil {
		return originConfig{}, err
	}
	if fields["schema"] == "nbsr-isp-origin-config-v1" && len(fields) == 2 {
		return c, nil
	}
	if fields["schema"] != "nbsr-origin-config-v2" || len(fields) != 5 {
		return originConfig{}, invalidConfig
	}
	c.authority, c.host, c.port = fields["service_authority"], fields["origin_host"], fields["origin_port"]
	if !c.valid() {
		return originConfig{}, invalidConfig
	}
	return c, nil
}

func run(ctx context.Context, input io.Reader, output io.Writer, cidr string, r resolver, d dialer) error {
	config, err := legacyOrigin(cidr)
	if err != nil {
		return err
	}
	return runConfigured(ctx, input, output, config, r, d)
}

// net/http can discard framing headers while parsing. Check the original
// header block because the adapter forwards those exact bytes.
func framingHeaders(raw []byte) (length, transfer bool) {
	_, headers, _ := bytes.Cut(raw, []byte("\n"))
	for len(headers) > 0 {
		var line []byte
		line, headers, _ = bytes.Cut(headers, []byte("\n"))
		if len(line) == 0 || bytes.Equal(line, []byte("\r")) {
			break
		}
		key, _, found := bytes.Cut(line, []byte(":"))
		if found {
			key = bytes.TrimSpace(key)
			length = length || bytes.EqualFold(key, []byte("Content-Length"))
			transfer = transfer || bytes.EqualFold(key, []byte("Transfer-Encoding"))
		}
	}
	return length, transfer
}

func runConfigured(ctx context.Context, input io.Reader, output io.Writer, config originConfig, r resolver, d dialer) error {
	if !config.valid() {
		return invalidConfig
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	type readResult struct {
		data []byte
		err  error
	}
	read := make(chan readResult, 1)
	go func() { data, err := io.ReadAll(io.LimitReader(input, maximumBytes+1)); read <- readResult{data, err} }()
	var raw []byte
	select {
	case result := <-read:
		if result.err != nil {
			return errors.New("request failed")
		}
		raw = result.data
	case <-ctx.Done():
		return ctx.Err()
	}
	if len(raw) == 0 || len(raw) > maximumBytes || bytes.IndexByte(raw, 0) >= 0 {
		return errors.New("invalid request")
	}
	if length, transfer := framingHeaders(raw); length || transfer {
		return errors.New("unsupported request framing")
	}
	buffer := bufio.NewReader(bytes.NewReader(raw))
	request, err := http.ReadRequest(buffer)
	if err != nil {
		return errors.New("invalid request")
	}
	defer request.Body.Close()
	if request.Method != "GET" || request.RequestURI != "/" || request.Host != config.authority || request.URL == nil || request.URL.Scheme != "" || request.URL.Host != "" || request.ContentLength != 0 || len(request.TransferEncoding) != 0 || len(request.Header.Values("Content-Length")) != 0 {
		return errors.New("unsupported request")
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, 1))
	if err != nil || len(body) != 0 || buffer.Buffered() != 0 {
		return errors.New("trailing request")
	}
	addresses, err := r.LookupIPAddr(ctx, config.host)
	if err != nil || len(addresses) != 1 || addresses[0].Zone != "" {
		return errors.New("origin resolution failed")
	}
	ip, ok := netip.AddrFromSlice(addresses[0].IP.To4())
	if !ok || !config.prefix.Contains(ip) {
		return errors.New("origin containment failed")
	}
	connection, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), config.port))
	if err != nil {
		return errors.New("origin connection failed")
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	if err := connection.SetDeadline(deadline); err != nil {
		return errors.New("origin deadline failed")
	}
	if _, err = io.Copy(connection, bytes.NewReader(raw)); err != nil {
		return errors.New("origin write failed")
	}
	response, err := io.ReadAll(io.LimitReader(connection, maximumBytes+1))
	if err != nil || len(response) == 0 || len(response) > maximumBytes {
		return errors.New("origin response failed")
	}
	length, transfer := framingHeaders(response)
	if length && transfer {
		return errors.New("conflicting origin response framing")
	}
	responseReader := bufio.NewReader(bytes.NewReader(response))
	parsed, err := http.ReadResponse(responseReader, request)
	if err != nil {
		return errors.New("origin response invalid")
	}
	defer parsed.Body.Close()
	if transfer && len(parsed.TransferEncoding) == 0 {
		return errors.New("unsupported origin response framing")
	}
	if parsed.StatusCode != 200 {
		return errors.New("origin did not succeed")
	}
	if _, err := io.ReadAll(io.LimitReader(parsed.Body, maximumBytes+1)); err != nil || responseReader.Buffered() != 0 {
		return errors.New("origin response incomplete or trailing")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	_, err = io.Copy(output, bytes.NewReader(response))
	return err
}

func main() {
	// The unchanged backend launcher clears the environment and sets cwd to
	// the executable parent. Only this sibling file selects the origin.
	file, err := os.Open("origin-config.json")
	var raw []byte
	if err == nil {
		raw, err = io.ReadAll(io.LimitReader(file, 1025))
		_ = file.Close()
	}
	if err == nil {
		var config originConfig
		config, err = parseOriginConfig(raw)
		if err == nil {
			err = runConfigured(context.Background(), os.Stdin, os.Stdout, config, net.DefaultResolver, &net.Dialer{})
		}
	}
	if err != nil {
		_, _ = io.WriteString(os.Stderr, "NBSR_DEMO_BACKEND_COMPLETE requests=0 status=failed\n")
		os.Exit(1)
	}
	_, err = io.WriteString(os.Stderr, "NBSR_DEMO_BACKEND_COMPLETE requests=1 status=ok\n")
	if err != nil {
		os.Exit(1)
	}
}
