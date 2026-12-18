//go:build nbsr_local_runtime && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"nbsr.local/interop/nbsr-go-peer/wirepeer"
)

// A brief browser bridge for the private proof, not an operational proxy.
// Every successful GET pulls the exact page through the running NBSR gateway.
func runBrowserPreview(t *testing.T, ctx context.Context, o options, client *wirepeer.RoadmapRuntimeClient, path, expected string) {
	t.Helper()
	if !regexp.MustCompile("^/[0-9a-f]{32}$").MatchString(path) {
		t.Fatal("invalid private preview path")
	}
	phase, cancel := context.WithCancel(ctx)
	defer cancel()
	out, done := make(readyWriter, 1), make(chan error, 1)
	go func() { done <- serve(phase, o, out) }()
	select {
	case b := <-out:
		if !bytes.Contains(b, []byte("LOCAL_GATEWAY_ACTIVE")) {
			t.Fatal("gateway not active")
		}
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	listener, err := net.Listen("tcp4", "127.0.0.1:18083")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var requests atomic.Int32
	srv := http.Server{ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 8 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.RequestURI() != path {
				http.NotFound(w, r)
				return
			}
			if requests.Add(1) > 20 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			call, end := context.WithTimeout(r.Context(), 4*time.Second)
			defer end()
			b, err := client.Fetch(call)
			if err != nil || b != expected {
				http.Error(w, "NBSR origin not available", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; base-uri 'none'; form-action 'none'")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-NBSR-Proof", "quic-origin")
			_, _ = io.WriteString(w, b)
		})}
	finished := make(chan error, 1)
	go func() { finished <- srv.Serve(listener) }()
	t.Log("CAELUM_BROWSER_BRIDGE_READY")
	select {
	case <-ctx.Done():
		_ = srv.Close()
		if err := <-finished; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	case err := <-finished:
		t.Error(err)
	}
	t.Logf("CAELUM_BROWSER_GETS %d", requests.Load())
}
