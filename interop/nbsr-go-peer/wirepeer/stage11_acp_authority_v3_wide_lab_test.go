//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestAuthorityV3WideProfileIsolation(t *testing.T) {
	p := compactV3TestProfile()
	type oldProfile struct {
		Version                                          string
		Installation                                     [16]byte
		Scope, GatewayScope, Policy                      [32]byte
		SourceOperator, SourceProfile, Service           string
		Operator, Gateway, Issuer, Source, Anchor, Clock [32]byte
		OwnerCount                                       uint8
		Owners                                           [4][32]byte
	}
	golden, _ := json.Marshal(oldProfile{p.Version, p.Installation, p.Scope, p.GatewayScope, p.Policy, p.SourceOperator, p.SourceProfile, p.Service, p.Operator, p.Gateway, p.Issuer, p.Source, p.Anchor, p.Clock, p.OwnerCount, p.Owners})
	raw, _ := json.Marshal(p)
	if !bytes.Equal(raw, golden) {
		t.Fatal("old profile bytes")
	}
	oldID := sha256.Sum256(append([]byte("NBSR isolated compact retention profile v3\x00"), golden...))
	oldPin := sha256.Sum256(append([]byte("NBSR isolated actual authority profile v3\x00"), oldID[:]...))
	got, e := authorityV3ProfilePin(p)
	if e != nil || got != oldPin {
		t.Fatal("old pin", e)
	}
	w := p
	w.Version = authorityV3WideProfileName
	w.OwnerCount = 32
	w.Owners = [4][32]byte{}
	for i := range w.WideOwners {
		w.WideOwners[i] = [32]byte{byte(i + 1)}
	}
	pin, e := authorityV3ProfilePin(w)
	if e != nil || pin == oldPin {
		t.Fatal("wide pin", e)
	}
	if _, e = compactV3ProfileID(w); e == nil {
		t.Fatal("old sidecar accepts wide")
	}
	raw, e = json.Marshal(w)
	if e != nil {
		t.Fatal(e)
	}
	var read compactRetentionProfileV3
	if e = json.Unmarshal(raw, &read); e != nil || read != w {
		t.Fatal("wide round trip", e)
	}
	for _, mut := range []func(*compactRetentionProfileV3){
		func(q *compactRetentionProfileV3) { q.Version = compactV3ProfileName },
		func(q *compactRetentionProfileV3) { q.Owners[0] = [32]byte{99} },
		func(q *compactRetentionProfileV3) { q.OwnerCount = 31 },
		func(q *compactRetentionProfileV3) { q.WideOwners[1] = q.WideOwners[0] },
		func(q *compactRetentionProfileV3) { q.OwnerCount = 33 },
	} {
		bad := w
		mut(&bad)
		if _, e = authorityV3ProfilePin(bad); e == nil {
			t.Fatal("invalid profile accepted")
		}
	}
	st := authorityV3State{Profile: oldPin, Revision: 1, SourceFloor: 1, SourceCheckpoint: [32]byte{1}}
	type oldState struct {
		Profile, Previous, SourceCheckpoint [32]byte
		Revision, SourceFloor               uint64
		Rows                                [4]authorityV3Row
		Replay                              []byte
	}
	expected, _ := json.Marshal(oldState{st.Profile, st.Previous, st.SourceCheckpoint, st.Revision, st.SourceFloor, st.Rows, st.Replay})
	actual, _ := json.Marshal(st)
	if !bytes.Equal(expected, actual) {
		t.Fatal("old checkpoint body bytes")
	}
}

func TestAuthorityV3WideReplayStorageBound(t *testing.T) {
	p := compactV3TestProfile()
	p.Version = authorityV3WideProfileName
	p.OwnerCount = 32
	p.Owners = [4][32]byte{}
	for i := range p.WideOwners {
		p.WideOwners[i] = [32]byte{byte(i + 1)}
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Gateway = [32]byte(pub)
	op, operator, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.Operator = [32]byte(op)
	pin, e := authorityV3ProfilePin(p)
	if e != nil {
		t.Fatal(e)
	}
	h := func(x string) [32]byte { return sha256.Sum256([]byte(x)) }
	st := authorityV3State{Profile: pin, Previous: h("prior"), Revision: compactV3MaxRevision - compactV3TerminalRevisionReserve, SourceFloor: 8192, SourceCheckpoint: h("source"), wide: true}
	st.Replay = make([]byte, 0, 32*256*49)
	for i := 0; i < 32; i++ {
		r := authorityV3Row{Owner: p.WideOwners[i], Device: h(fmt.Sprint("device", i)), Proof: h(fmt.Sprint("proof", i)), Binding: h(fmt.Sprint("binding", i)), Session: [16]byte{byte(i + 1)}, Channel: [16]byte{byte(i + 33)}, Generation: 256, Deadline: 1780000200, HardDeadline: 1780000300, LastApplied: h(fmt.Sprint("applied", i))}
		for n := 0; n < 256; n++ {
			req := [16]byte{}
			if n != 0 {
				req = [16]byte{byte(i + 1), byte(n)}
			}
			r.Current = h(fmt.Sprintf("digest-%d-%d", i, n))
			st.Replay = append(st.Replay, byte(i))
			st.Replay = append(st.Replay, req[:]...)
			st.Replay = append(st.Replay, r.Current[:]...)
		}
		st.WideRows[i] = r
	}
	store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	cp, e := store.publish(p, st, key)
	if e != nil {
		t.Fatal(e)
	}
	got, e := store.read(p, cp)
	if e != nil || len(got.Replay) != 401408 || got.WideRows[31] != st.WideRows[31] {
		t.Fatal("readback", e)
	}
	f, e := os.Stat(filepath.Join(store.Dir, coldCheckpointFile))
	if e != nil || f.Size() > 1<<20 {
		t.Fatal("cap", e)
	}
	t.Logf("wide owners=32 exact replay entries=%d bytes=%d signed=%d", len(got.Replay)/49, len(got.Replay), f.Size())
	bad := st
	bad.WideRows[31].Current = [32]byte(st.Replay[17:49])
	if _, e = store.publish(p, bad, key); e == nil {
		t.Fatal("cross owner replay")
	}
	bad = st
	bad.Rows[0] = st.WideRows[0]
	if _, e = store.publish(p, bad, key); e == nil {
		t.Fatal("mixed shape")
	}
	bad = st
	bad.wide = false
	if _, e = store.publish(p, bad, key); e == nil {
		t.Fatal("narrow shape")
	}
	bad = st
	bad.Replay = authorityV3ReplayAppend(bad.Replay, 31, [16]byte{99}, h("excess"))
	if _, e = store.publish(p, bad, key); e == nil {
		t.Fatal("excess replay")
	}
	if _, e = store.read(compactV3TestProfile(), cp); e == nil {
		t.Fatal("cross profile read")
	}
	if _, e = store.read(p, cp); e != nil {
		t.Fatal("prior state overwritten", e)
	}
	for i := range st.WideRows {
		term, e := signAuthorityV3Terminal(p, cp, got.WideRows[i], got.Revision+1, operator)
		if e != nil {
			t.Fatal(e)
		}
		prior := cp
		cp, e = store.revoke(p, cp, term, key)
		if e != nil {
			t.Fatalf("terminal reserve %d: %v", i, e)
		}
		if _, e = store.revoke(p, prior, term, key); e == nil {
			t.Fatal("stale terminal CAS")
		}
		next, e := store.read(p, cp)
		if e != nil {
			t.Fatal(e)
		}
		if next.Revision != got.Revision+1 || !bytes.Equal(next.Replay, got.Replay) {
			t.Fatal("terminal advances or replay")
		}
		for j, row := range got.WideRows {
			if j == i {
				row.Terminal = true
			}
			if next.WideRows[j] != row {
				t.Fatalf("terminal changed sibling %d", j)
			}
		}
		got = next
	}
	if got.Revision != compactV3MaxRevision {
		t.Fatal("reserve not exhausted exactly")
	}
	t.Logf("all 32 terminal revisions retained full replay; final revision %d", got.Revision)
}
