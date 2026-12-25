//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestHeldClientAdmissionPrivatePipes(t *testing.T) {
	pipe := func() (*os.File, *os.File) {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { r.Close(); w.Close() })
		return r, w
	}
	controlIn, _ := pipe()
	_, controlOut := pipe()
	grantIn, ackOut := pipe()
	grantRead, grantOut := pipe()
	if _, e := newHeldClientAdmission(controlIn, controlOut, grantIn, controlOut); e == nil {
		t.Fatal("control pipe alias accepted")
	}
	a, e := newHeldClientAdmission(controlIn, controlOut, grantIn, grantOut)
	if e != nil {
		t.Fatal(e)
	}
	req := heldAdmissionRequest{Owner: [32]byte{1}, Proof: [32]byte{2}, Leaf: []byte{3}, Wire: []byte{4}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		var got heldAdmissionRequest
		e := json.NewDecoder(bufio.NewReader(grantRead)).Decode(&got)
		if e == nil && (got.Owner != req.Owner || got.Proof != req.Proof || sha256.Sum256(got.Wire) != sha256.Sum256(req.Wire)) {
			e = ErrBindingMismatch
		}
		if e == nil {
			e = json.NewEncoder(ackOut).Encode(heldAdmissionReply{Owner: req.Owner, Digest: sha256.Sum256(req.Wire), Accepted: true})
		}
		done <- e
	}()
	if e = a.first(ctx, req); e != nil {
		t.Fatal("valid bounded handoff", e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if a.first(ctx, req) == nil {
		t.Fatal("duplicate first submission accepted")
	}
}

func TestHeldClientAdmissionRejectsWrongAck(t *testing.T) {
	var f [8]*os.File
	for i := 0; i < len(f); i += 2 {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		f[i], f[i+1] = r, w
		defer r.Close()
		defer w.Close()
	}
	a, e := newHeldClientAdmission(f[0], f[3], f[4], f[7])
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	req := heldAdmissionRequest{Owner: [32]byte{1}, Proof: [32]byte{2}, Leaf: []byte{3}, Wire: []byte{4}}
	done := make(chan error, 1)
	go func() {
		var got heldAdmissionRequest
		e := json.NewDecoder(f[6]).Decode(&got)
		if e == nil {
			e = json.NewEncoder(f[5]).Encode(heldAdmissionReply{Owner: got.Owner, Digest: [32]byte{9}, Accepted: true})
		}
		done <- e
	}()
	if a.first(ctx, req) == nil {
		t.Fatal("wrong digest ACK accepted")
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if a.first(ctx, req) == nil {
		t.Fatal("failed admission retried")
	}
}
