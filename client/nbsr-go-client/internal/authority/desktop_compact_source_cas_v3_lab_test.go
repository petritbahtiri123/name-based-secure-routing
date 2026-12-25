//go:build roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCompactV3SourceCAS(t *testing.T) {
	ctx := context.Background()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(idempotencyTestRoot(t), "cas")
	if e = CreateLocalOperatorDirectory(dir); e != nil {
		t.Fatal(e)
	}
	profile := sha256.Sum256([]byte("profile"))
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	j := sourceV3CAS{dir: dir, profile: profile, source: [32]byte(pub), signer: key}
	initial := sourceV3CASHead{Pin: h("gateway1"), State: h("state1"), Revision: 1}
	pin, e := j.init(ctx, initial)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = j.init(ctx, initial); e == nil {
		t.Fatal("reinitialized")
	}
	for n := uint64(2); n <= 5; n++ {
		prior := pin
		next := sourceV3CASHead{Pin: h(string(rune(n))), State: h(string(rune(n + 10))), Revision: n}
		raw := []byte{byte(n), 1, 2, 3}
		ref := sourceV3CASRef{Owner: h("owner"), Candidate: next, Record: sha256.Sum256(raw)}
		// Two writers with the same external prior pin; exactly one wins.
		var wg sync.WaitGroup
		type result struct {
			pin [32]byte
			err error
		}
		results := make(chan result, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); v, e := j.prepare(ctx, prior, ref, raw); results <- result{v, e} }()
		}
		wg.Wait()
		close(results)
		wins := 0
		for r := range results {
			if r.err == nil {
				wins++
				pin = r.pin
			}
		}
		if wins != 1 {
			t.Fatalf("CAS winners=%d", wins)
		}
		if _, e = j.read(prior); e == nil {
			t.Fatal("stale prior accepted")
		}
		if _, e = j.prepare(ctx, pin, ref, raw); e == nil {
			t.Fatal("overwrote unresolved")
		}
		if _, e = j.confirm(ctx, pin, ref, initial); e == nil {
			t.Fatal("wrong gateway readback")
		}
		pending := pin
		pin, e = j.confirm(ctx, pin, ref, next)
		if e != nil {
			t.Fatal(e)
		}
		if got, e := j.confirm(ctx, pin, ref, next); e != nil || got != pin {
			t.Fatal("idempotent confirm", e)
		}
		if _, e = j.confirm(ctx, pending, ref, next); e == nil {
			t.Fatal("stale confirm accepted")
		}
		state, e := j.read(pin)
		if e != nil || state.Body.Accepted != next || state.Body.Pending != (sourceV3CASRef{}) || state.Body.Last != ref {
			t.Fatal("bad accepted state", e)
		}
		rows, e := os.ReadDir(dir)
		if e != nil || len(rows) > 4 {
			t.Fatal("unbounded files", e, len(rows))
		}
		initial = next
	}
	path := filepath.Join(dir, "source-state-v3.json")
	raw, found, e := readEnrollmentStateBlob(path)
	if e != nil || !found {
		t.Fatal(e)
	}
	raw[len(raw)/2] ^= 1
	if e = replaceEnrollmentStateAtomically(path, raw); e != nil {
		t.Fatal(e)
	}
	if _, e = j.read(pin); e == nil {
		t.Fatal("tampered state accepted")
	}
	if _, e = j.read(sha256.Sum256(raw)); e == nil {
		t.Fatal("tampered signature accepted with recomputed pin")
	}
}

type sourceV3CASRefusingSigner struct{ crypto.Signer }

func (sourceV3CASRefusingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, ErrProviderUnavailable
}

func TestCompactV3SourceCASInterruptedPrepare(t *testing.T) {
	ctx := context.Background()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(idempotencyTestRoot(t), "cas")
	if e = CreateLocalOperatorDirectory(dir); e != nil {
		t.Fatal(e)
	}
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	j := sourceV3CAS{dir: dir, profile: h("profile"), source: [32]byte(pub), signer: key}
	old := sourceV3CASHead{Pin: h("old"), State: h("old state"), Revision: 9}
	pin, e := j.init(ctx, old)
	if e != nil {
		t.Fatal(e)
	}
	next := sourceV3CASHead{Pin: h("new"), State: h("new state"), Revision: 10}
	raw := []byte("exact pending")
	ref := sourceV3CASRef{Owner: h("owner"), Record: sha256.Sum256(raw), Candidate: next}
	refusing := j
	refusing.signer = sourceV3CASRefusingSigner{key}
	// Slot durable but signature/publication refused. Prior remains pinned.
	if _, e = refusing.prepare(ctx, pin, ref, raw); e == nil {
		t.Fatal("unexpected publication")
	}
	rs, e := j.read(pin)
	if e != nil || rs.Body.Accepted != old || rs.Body.PendingSlot != 0 {
		t.Fatal("prior lost", e)
	}
	if _, e = j.readSlot(1, ref.Record); e != nil {
		t.Fatal("staged slot absent", e)
	}
	wrong := ref
	wrong.Record = h("other")
	if _, e = j.prepare(ctx, pin, wrong, []byte("other")); e == nil {
		t.Fatal("overwrote orphan")
	}
	pending, e := j.prepare(ctx, pin, ref, raw)
	if e != nil {
		t.Fatal("exact retry", e)
	}
	if _, e = refusing.confirm(ctx, pending, ref, next); e == nil {
		t.Fatal("unexpected confirmation")
	}
	if rs, e = j.read(pending); e != nil || rs.Body.Pending != ref || rs.Body.Accepted != old {
		t.Fatal("lost pending", e)
	}
	final, e := j.confirm(ctx, pending, ref, next)
	if e != nil {
		t.Fatal(e)
	}
	public := j
	public.signer = nil
	if rs, e = public.read(final); e != nil || rs.Body.Accepted != next || rs.Body.Last != ref {
		t.Fatal("public-only read", e)
	}
	wrongPublic := public
	wrongPublic.source = h("wrong source")
	if _, e = wrongPublic.read(final); e == nil {
		t.Fatal("wrong key")
	}
	wrongPublic = public
	wrongPublic.profile = h("wrong profile")
	if _, e = wrongPublic.read(final); e == nil {
		t.Fatal("wrong profile")
	}
	if e = replaceEnrollmentStateAtomically(j.slotPath(1), []byte("tampered")); e != nil {
		t.Fatal(e)
	}
	if _, e = public.read(final); e == nil {
		t.Fatal("tampered confirmed slot")
	}
}

func TestCompactV3SourceCASGenesis(t *testing.T) {
	ctx := context.Background()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	dir := filepath.Join(idempotencyTestRoot(t), "cas")
	if e = CreateLocalOperatorDirectory(dir); e != nil {
		t.Fatal(e)
	}
	h := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	j := sourceV3CAS{dir: dir, profile: h("profile"), source: [32]byte(pub), signer: key}
	raw := []byte("genesis")
	ref := sourceV3CASRef{Owner: j.profile, Record: sha256.Sum256(raw), Candidate: sourceV3CASHead{Pin: h("head"), State: h("state"), Revision: 1}}
	pin, e := j.initPending(ctx, ref, raw)
	if e != nil {
		t.Fatal(e)
	}
	r, e := j.read(pin)
	if e != nil || r.Body.Accepted != (sourceV3CASHead{}) || r.Body.Pending != ref {
		t.Fatal("premature accepted", e)
	}
	if _, e = j.initPending(ctx, ref, raw); e == nil {
		t.Fatal("recommissioned")
	}
	if _, e = j.confirm(ctx, pin, ref, sourceV3CASHead{}); e == nil {
		t.Fatal("invalid genesis confirmation")
	}
	accepted, e := j.confirm(ctx, pin, ref, ref.Candidate)
	if e != nil {
		t.Fatal(e)
	}
	r, e = j.read(accepted)
	if e != nil || r.Body.Accepted != ref.Candidate || r.Body.Sequence != 2 || r.Body.PendingSlot != 0 {
		t.Fatal("invalid genesis acceptance", e)
	}
}
