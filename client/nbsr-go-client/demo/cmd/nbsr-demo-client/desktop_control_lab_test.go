//go:build roadmap_fixture

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"nbsr.local/client/nbsr-go-client/demo/internal/testfixture"
)

func TestDesktopControlPrivateProcessRealFlow(t *testing.T) {
	testfixture.UseAliasedTemp(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inW.Close()
	defer outR.Close()
	done := make(chan error, 1)
	go func() { defer outW.Close(); defer inR.Close(); done <- runDesktopControl(ctx, inR, outW) }()
	decoder := json.NewDecoder(outR)
	read := func() desktopReply {
		t.Helper()
		var reply desktopReply
		if err := decoder.Decode(&reply); err != nil {
			select {
			case workerErr := <-done:
				t.Fatalf("worker reply: %v; worker exit: %v", err, workerErr)
			default:
				t.Fatal(err)
			}
		}
		return reply
	}
	call := func(action string, words ...string) desktopReply {
		t.Helper()
		request := map[string]any{"action": action}
		if len(words) > 0 {
			request["words"] = words
		}
		if err := json.NewEncoder(inW).Encode(request); err != nil {
			t.Fatal(err)
		}
		return read()
	}
	ready := read()
	if ready.State != desktopProcessMode || ready.Service == "" {
		t.Fatal("not a control-only lab")
	}
	if _, err := fmt.Fprintln(inW, `{"action":"pair","action":"operator"}`); err != nil {
		t.Fatal(err)
	}
	if read().Status != "error" {
		t.Fatal("duplicate key accepted")
	}
	if got := call("profile"); got.Status != "denied" || got.Profile != nil {
		t.Fatal("ephemeral worker exposed protected commissioning")
	}
	if got := call("check"); got.State != "not_enrolled" {
		t.Fatal(got.State)
	}
	pair := call("pair")
	if pair.Receipt == nil || len(pair.Receipt.Code) != 8 || len(pair.Receipt.Fingerprint) != 64 {
		t.Fatal("invalid pairing receipt")
	}
	if got := call("check"); got.State != "pending" {
		t.Fatal(got.State)
	}
	if got := call("operator", "approve", "C", pair.Receipt.Code); got.Status != "denied" {
		t.Fatal("code-only approved")
	}
	if got := call("operator", "approve", "C", pair.Receipt.Code, pair.Receipt.Fingerprint); got.Status != "ok" {
		t.Fatal("approval failed")
	}
	if got := call("check"); got.State != "policy_denied" {
		t.Fatal("access before grant", got.State)
	}
	if got := call("operator", "grant", "C", ready.Service); got.Status != "ok" {
		t.Fatal("grant failed")
	}
	if got := call("check"); got.State != "grant_verified" || got.Status != "ok" {
		t.Fatal("signed grant missing", got)
	}
	if got := call("operator", "revoke", "C"); got.Status != "ok" {
		t.Fatal("withdrawal failed")
	}
	if got := call("check"); got.State != "revoked" {
		t.Fatal("cached admission after revocation", got.State)
	}
	if got := call("operator", "status"); got.Message != "C gateway revocation pending; new grants denied." {
		t.Fatal("no gateway receipt", got.Message)
	}
	if got := call("quit"); got.Status != "ok" {
		t.Fatal("shutdown refused")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("process did not close")
	}
}
