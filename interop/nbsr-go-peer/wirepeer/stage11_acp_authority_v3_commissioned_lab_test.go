//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func commissionedFixtureProfile(n uint8) compactRetentionProfileV3 {
	p := compactV3TestProfile()
	p.Version = "authority-retention-v3-commissioned32"
	p.OwnerCount = n
	p.Owners = [4][32]byte{}
	for i := 0; i < int(n) && i < len(p.WideOwners); i++ {
		p.WideOwners[i] = [32]byte{byte(i + 1)}
	}
	return p
}

func TestAuthorityV3CommissionedProfileDefaultDeny(t *testing.T) {
	for _, count := range []uint8{1, 2, 32} {
		p := commissionedFixtureProfile(count)
		pin, e := authorityV3ProfilePin(p)
		if e != nil {
			t.Fatalf("commissioned profile %d rejected: %v", count, e)
		}
		raw, e := json.Marshal(p)
		if e != nil {
			t.Fatal(e)
		}
		var read compactRetentionProfileV3
		if json.Unmarshal(raw, &read) != nil || read != p {
			t.Fatal("profile canonical roundtrip")
		}
		st := authorityV3State{Profile: pin, Revision: 1, SourceFloor: 1, SourceCheckpoint: [32]byte{5}, wide: true}
		for i := 0; i < int(count); i++ {
			st.WideRows[i] = authorityV3Row{Owner: p.WideOwners[i]}
		}
		if !authorityV3StateValid(p, st) {
			t.Fatal("owner-only roster rejected")
		}
		for _, row := range st.rows() {
			if st.allows(row.Owner, row.Device, row.Proof, row.Current, 1780000000, true) || st.allows(row.Owner, row.Device, row.Proof, row.Current, 1780000000, false) {
				t.Fatal("placeholder authorized")
			}
		}
		for _, mut := range []func(*authorityV3State){
			func(s *authorityV3State) { s.WideRows[0].Device = [32]byte{1} },
			func(s *authorityV3State) { s.WideRows[0].Current = [32]byte{1} },
			func(s *authorityV3State) { s.WideRows[0].Generation = 1 },
			func(s *authorityV3State) { s.WideRows[0].HardDeadline = 1780000001 },
			func(s *authorityV3State) { s.WideRows[0].Owner = [32]byte{99} },
			func(s *authorityV3State) { s.Replay = authorityV3ReplayAppend(nil, 0, [16]byte{}, [32]byte{1}) },
		} {
			bad := st
			mut(&bad)
			if authorityV3StateValid(p, bad) {
				t.Fatal("malformed placeholder accepted")
			}
		}
		terminal := st
		terminal.WideRows[0].Terminal = true
		if !authorityV3StateValid(p, terminal) || terminal.allows(p.WideOwners[0], [32]byte{}, [32]byte{}, [32]byte{}, 1780000000, true) {
			t.Fatal("terminal placeholder accepted access")
		}
	}
	for _, count := range []uint8{0, 33} {
		if _, e := authorityV3ProfilePin(commissionedFixtureProfile(count)); e == nil {
			t.Fatal("capacity bound")
		}
	}
	p := commissionedFixtureProfile(2)
	p.WideOwners[1] = p.WideOwners[0]
	if _, e := authorityV3ProfilePin(p); e == nil {
		t.Fatal("duplicate owners")
	}
	p = commissionedFixtureProfile(2)
	old := p
	old.Version = authorityV3RefillProfileName
	cpin, e := authorityV3ProfilePin(p)
	if e != nil {
		t.Fatal(e)
	}
	opin, e := authorityV3ProfilePin(old)
	if e != nil || cpin == opin {
		t.Fatal("cross-profile domain")
	}
	if _, e := compactV3ProfileID(p); e == nil {
		t.Fatal("legacy sidecar accepted commissioned")
	}
	st := authorityV3State{Profile: opin, Revision: 1, SourceFloor: 1, SourceCheckpoint: [32]byte{2}, wide: true}
	st.WideRows[0] = authorityV3Row{Owner: old.WideOwners[0]}
	st.WideRows[1] = authorityV3Row{Owner: old.WideOwners[1]}
	if authorityV3StateValid(old, st) {
		t.Fatal("old profile accepts placeholder")
	}
}

func commissionedSignedFixture(t *testing.T, n uint8) (compactRetentionProfileV3, ed25519.PrivateKey, ed25519.PrivateKey, ed25519.PrivateKey, func(uint64) RoadmapACPRetentionFloorV2) {
	t.Helper()
	p := commissionedFixtureProfile(n)
	mk := func(dst *[32]byte) ed25519.PrivateKey {
		pub, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		*dst = [32]byte(pub)
		return k
	}
	gateway, source, operator := mk(&p.Gateway), mk(&p.Source), mk(&p.Operator)
	floor := func(rev uint64) RoadmapACPRetentionFloorV2 {
		f := RoadmapACPRetentionFloorV2{SourceOperator: p.SourceOperator, Profile: p.SourceProfile, Generation: rev, Checkpoint: sha256.Sum256([]byte(fmt.Sprintf("source-%d", rev)))}
		m := append([]byte("NBSR-DESKTOP-LAB-POLICY-ANCHOR-v1\x00"), p.Scope[:]...)
		m = append(m, f.Checkpoint[:]...)
		m = binary.BigEndian.AppendUint64(m, rev)
		f.SignedEvidence = ed25519.Sign(source, m)
		return f
	}
	return p, gateway, source, operator, floor
}

func TestAuthorityV3CommissionedFirstGrantCAS(t *testing.T) {
	p, g, source, operator, floor := commissionedSignedFixture(t, 3)
	store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	roster, e := signAuthorityV3Commission(p, floor(1), source)
	if e != nil {
		t.Fatal(e)
	}
	other := p
	other.Policy[0] ^= 1
	if _, e = store.provisionCommissioned(other, roster, floor(1), g); e == nil {
		t.Fatal("cross profile roster")
	}
	badRoster := roster
	badRoster.Signature[0] ^= 1
	if _, e = store.provisionCommissioned(p, badRoster, floor(1), g); e == nil {
		t.Fatal("tampered roster")
	}
	if _, e = store.provisionCommissioned(p, roster, floor(2), g); e == nil {
		t.Fatal("wrong expected floor")
	}
	pin, e := store.provisionCommissioned(p, roster, floor(1), g)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = store.provisionCommissioned(p, roster, floor(1), g); e == nil {
		t.Fatal("recommissioned live store")
	}
	init, e := store.read(p, pin)
	if e != nil {
		t.Fatal(e)
	}
	now := int64(1780000000)
	hash := func(s string) [32]byte { return sha256.Sum256([]byte(s)) }
	row := func(i int) authorityV3Row {
		return authorityV3Row{Owner: p.WideOwners[i], Device: hash(fmt.Sprintf("device%d", i)), Proof: hash(fmt.Sprintf("proof%d", i)), Current: hash(fmt.Sprintf("grant%d", i)), Generation: 1, Deadline: now + 180, HardDeadline: now + 28800}
	}
	a, b, c := row(0), row(1), row(2)
	if init.allows(a.Owner, a.Device, a.Proof, a.Current, now, true) {
		t.Fatal("pairing alone grants access")
	}
	if _, e = signAuthorityV3Initial(p, a, floor(2), source); e == nil {
		t.Fatal("legacy initial signature allowed")
	}
	issue := func(st authorityV3State, pin [32]byte, r authorityV3Row, f RoadmapACPRetentionFloorV2) authorityV3FirstGrant {
		t.Helper()
		v, e := signAuthorityV3FirstGrant(p, pin, st, r, f, now, now+28801, source)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	ga := issue(init, pin, a, floor(2))
	gbStale := issue(init, pin, b, floor(2))
	for _, mut := range []func(*authorityV3FirstGrant){
		func(v *authorityV3FirstGrant) { v.Signature[0] ^= 1 },
		func(v *authorityV3FirstGrant) { v.Body.Row.Owner = b.Owner },
		func(v *authorityV3FirstGrant) { v.Body.Prior[0] ^= 1 },
		func(v *authorityV3FirstGrant) { v.Body.Row.Deadline++ },
		func(v *authorityV3FirstGrant) { v.Body.Floor.Generation++ },
	} {
		bad := ga
		mut(&bad)
		if _, e = store.issueCommissioned(p, pin, bad, floor(2), now, g); e == nil {
			t.Fatal("tampered first grant")
		}
		if _, e = store.read(p, pin); e != nil {
			t.Fatal("rejection changed durable head", e)
		}
	}
	if _, e = store.issueCommissioned(p, pin, ga, floor(1), now, g); e == nil {
		t.Fatal("stale external source floor")
	}
	if _, e = store.issueCommissioned(p, pin, ga, floor(2), a.Deadline, g); e == nil {
		t.Fatal("expired grant")
	}
	if _, e = store.issueCommissioned(p, pin, ga, floor(2), now-1, g); e == nil {
		t.Fatal("future grant")
	}
	p2, e := store.issueCommissioned(p, pin, ga, floor(2), now, g)
	if e != nil {
		t.Fatal(e)
	}
	st, e := store.read(p, p2)
	if e != nil {
		t.Fatal(e)
	}
	if st.Revision != 2 || st.SourceFloor != 2 || !st.allows(a.Owner, a.Device, a.Proof, a.Current, now, true) || st.allows(b.Owner, b.Device, b.Proof, b.Current, now, true) || st.WideRows[1] != init.WideRows[1] || st.WideRows[2] != init.WideRows[2] {
		t.Fatal("independent first grant")
	}
	if _, e = store.issueCommissioned(p, p2, ga, floor(2), now, g); e == nil {
		t.Fatal("duplicate")
	}
	if _, e = store.issueCommissioned(p, p2, gbStale, floor(2), now, g); e == nil {
		t.Fatal("stale sibling proof")
	}
	for _, mut := range []func(*authorityV3Row){
		func(r *authorityV3Row) { r.Owner = [32]byte{99} },
		func(r *authorityV3Row) { r.Owner = a.Owner },
		func(r *authorityV3Row) { r.Current = a.Current },
		func(r *authorityV3Row) { r.Device = a.Device },
		func(r *authorityV3Row) { r.Proof = a.Proof },
		func(r *authorityV3Row) { r.Generation = 2 },
		func(r *authorityV3Row) { r.Binding = [32]byte{1} },
		func(r *authorityV3Row) { r.Deadline = now + 181 },
		func(r *authorityV3Row) { r.HardDeadline = now + 28801 },
		func(r *authorityV3Row) { r.Terminal = true },
	} {
		bad := b
		mut(&bad)
		if _, e = signAuthorityV3FirstGrant(p, p2, st, bad, floor(3), now, now+28801, source); e == nil {
			t.Fatal("malformed or duplicate first grant")
		}
	}
	if _, e = signAuthorityV3FirstGrant(p, p2, st, b, floor(2), now, now+28801, source); e == nil {
		t.Fatal("nonadvancing source")
	}
	if _, e = signAuthorityV3FirstGrant(p, p2, st, b, floor(3), now, now+100, source); e == nil {
		t.Fatal("credential cutoff")
	}
	if _, e = signAuthorityV3FirstGrant(p, p2, st, b, floor(3), now, now+28801, g); e == nil {
		t.Fatal("wrong signer")
	}
	gb := issue(st, p2, b, floor(3))
	p3, e := store.issueCommissioned(p, p2, gb, floor(3), now, g)
	if e != nil {
		t.Fatal(e)
	}
	both, e := store.read(p, p3)
	if e != nil {
		t.Fatal(e)
	}
	if both.WideRows[0] != st.WideRows[0] || both.WideRows[2] != init.WideRows[2] || !both.allows(b.Owner, b.Device, b.Proof, b.Current, now, true) || len(both.Replay) != 2*authorityV3ReplayWidth {
		t.Fatal("sibling altered")
	}
	// Revoke one issued owner and an unissued commissioned placeholder.
	term, e := signAuthorityV3Terminal(p, p3, both.WideRows[0], 4, operator)
	if e != nil {
		t.Fatal(e)
	}
	p4, e := store.revoke(p, p3, term, g)
	if e != nil {
		t.Fatal(e)
	}
	revoked, e := store.read(p, p4)
	if e != nil {
		t.Fatal(e)
	}
	if revoked.allows(a.Owner, a.Device, a.Proof, a.Current, now, true) || !revoked.allows(b.Owner, b.Device, b.Proof, b.Current, now, true) || !bytes.Equal(both.Replay, revoked.Replay) || revoked.WideRows[1] != both.WideRows[1] {
		t.Fatal("selective revoke")
	}
	if _, e = signAuthorityV3FirstGrant(p, p4, revoked, a, floor(4), now, now+28801, source); e == nil {
		t.Fatal("revoked row reissued")
	}
	tc, e := signAuthorityV3Terminal(p, p4, revoked.WideRows[2], 5, operator)
	if e != nil {
		t.Fatal(e)
	}
	p5, e := store.revoke(p, p4, tc, g)
	if e != nil {
		t.Fatal(e)
	}
	final, e := store.read(p, p5)
	if e != nil {
		t.Fatal(e)
	}
	if !final.WideRows[2].Terminal || final.WideRows[1] != both.WideRows[1] || !bytes.Equal(final.Replay, both.Replay) {
		t.Fatal("terminal placeholder mutated sibling/replay")
	}
	if _, e = signAuthorityV3FirstGrant(p, p5, final, c, floor(4), now, now+28801, source); e == nil {
		t.Fatal("terminal placeholder reissued")
	}
	if _, e = store.read(p, p3); e == nil {
		t.Fatal("old checkpoint read")
	}
	if e = (&liveLabGate{}).installAuthorityV3Static(store, p, p5, nil); e == nil {
		t.Fatal("legacy gateway fallback")
	}
}

func TestAuthorityV3CommissionedConcurrentAndReserve(t *testing.T) {
	p, g, source, operator, floor := commissionedSignedFixture(t, 32)
	store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	roster, e := signAuthorityV3Commission(p, floor(1), source)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := store.provisionCommissioned(p, roster, floor(1), g)
	if e != nil {
		t.Fatal(e)
	}
	initial, e := store.read(p, pin)
	if e != nil {
		t.Fatal(e)
	}
	now := int64(1780000000)
	grants := make([]authorityV3FirstGrant, 32)
	for i := range grants {
		r := authorityV3Row{Owner: p.WideOwners[i], Device: sha256.Sum256([]byte(fmt.Sprintf("d%d", i))), Proof: sha256.Sum256([]byte(fmt.Sprintf("p%d", i))), Current: sha256.Sum256([]byte(fmt.Sprintf("g%d", i))), Generation: 1, Deadline: now + 30, HardDeadline: now + 60}
		grants[i], e = signAuthorityV3FirstGrant(p, pin, initial, r, floor(2), now, now+60, source)
		if e != nil {
			t.Fatal(e)
		}
	}
	// Unknown file blocks write, and the old independently pinned head still
	// holds after removing only the synthetic fault marker.
	fault := filepath.Join(store.Dir, "fixture-fault")
	if e = os.WriteFile(fault, []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = store.issueCommissioned(p, pin, grants[0], floor(2), now, g); e == nil {
		t.Fatal("unknown inventory accepted")
	}
	if e = os.Remove(fault); e != nil {
		t.Fatal(e)
	}
	if _, e = store.read(p, pin); e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	wins := make(chan [32]byte, 32)
	for _, grant := range grants {
		wg.Add(1)
		go func(v authorityV3FirstGrant) {
			defer wg.Done()
			if got, e := store.issueCommissioned(p, pin, v, floor(2), now, g); e == nil {
				wins <- got
			}
		}(grant)
	}
	wg.Wait()
	close(wins)
	if len(wins) != 1 {
		t.Fatalf("commissioning concurrent CAS wins=%d", len(wins))
	}
	winner := <-wins
	st, e := store.read(p, winner)
	if e != nil {
		t.Fatal(e)
	}
	granted := 0
	for _, r := range st.rows() {
		if r.Generation == 1 {
			granted++
		}
	}
	if granted != 1 || len(st.Replay) != authorityV3ReplayWidth || st.Revision != 2 {
		t.Fatal("multiple grants or replay mutation")
	}
	// At the nonterminal boundary, every owner (including unissued) may
	// still be fenced with no reuse. No further first grant can consume
	// those reserved terminal revisions.
	st.Revision = compactV3MaxRevision - compactV3TerminalRevisionReserve
	st.Previous = winner
	boundary, e := store.publish(p, st, g)
	if e != nil {
		t.Fatal(e)
	}
	for i, r := range st.rows() {
		if r.Generation == 0 {
			if _, e = signAuthorityV3FirstGrant(p, boundary, st, grants[i].Body.Row, floor(3), now, now+60, source); e == nil {
				t.Fatal("terminal reserve consumed")
			}
		}
	}
	originalReplay := bytes.Clone(st.Replay)
	for i := range st.WideRows {
		r := st.WideRows[i]
		terminal, e := signAuthorityV3Terminal(p, boundary, r, st.Revision+1, operator)
		if e != nil {
			t.Fatal(e)
		}
		boundary, e = store.revoke(p, boundary, terminal, g)
		if e != nil {
			t.Fatal(e)
		}
		st, e = store.read(p, boundary)
		if e != nil {
			t.Fatal(e)
		}
		if !st.WideRows[i].Terminal || !bytes.Equal(st.Replay, originalReplay) {
			t.Fatal("terminal disposition")
		}
	}
	if st.Revision != compactV3MaxRevision {
		t.Fatal("wrong terminal boundary")
	}
	t.Logf("32 simultaneous initial CAS: 1 committed; 32 terminal dispositions preserved at reserved boundary %d", st.Revision)
}

type commissionedOpaqueSigner struct {
	key         ed25519.PrivateKey
	wrong, fail bool
	calls       int
}

func (s *commissionedOpaqueSigner) Public() crypto.PublicKey { return s.key.Public() }
func (s *commissionedOpaqueSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls++
	if opts == nil || opts.HashFunc() != crypto.Hash(0) || s.fail {
		return nil, errors.New("fixture signer refused")
	}
	sig := ed25519.Sign(s.key, msg)
	if s.wrong {
		sig[0] ^= 1
	}
	return sig, nil
}
func TestAuthorityV3CommissionedOpaqueSourceSigner(t *testing.T) {
	p, g, source, _, floor := commissionedSignedFixture(t, 2)
	opaque := &commissionedOpaqueSigner{key: source}
	roster, e := SignRoadmapAuthorityV3Commission(p, floor(1), opaque)
	if e != nil || opaque.calls != 1 {
		t.Fatal("opaque source signer roster", e)
	}
	old, e := SignRoadmapAuthorityV3Commission(p, floor(1), source)
	if e != nil || old.Signature != roster.Signature {
		t.Fatal("signature bytes changed")
	}
	store := authorityV3Store{Dir: ownedWirepeerTestDir(t)}
	pin, e := store.provisionCommissioned(p, roster, floor(1), g)
	if e != nil {
		t.Fatal(e)
	}
	now := int64(1780000000)
	r := authorityV3Row{Owner: p.WideOwners[0], Device: [32]byte{11}, Proof: [32]byte{12}, Current: [32]byte{13}, Generation: 1, Deadline: now + 30, HardDeadline: now + 60}
	first, e := SignRoadmapAuthorityV3FirstGrant(store.Dir, p, pin, r, floor(1), floor(2), now, now+60, opaque)
	if e != nil || opaque.calls != 2 {
		t.Fatal("opaque source signer first grant", e)
	}
	if _, e = store.issueCommissioned(p, pin, first, floor(2), now, g); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []crypto.Signer{nil, (*commissionedOpaqueSigner)(nil), ed25519.PrivateKey{}, ed25519.PrivateKey{1}, &commissionedOpaqueSigner{key: g}, &commissionedOpaqueSigner{key: source, wrong: true}, &commissionedOpaqueSigner{key: source, fail: true}} {
		if _, e = SignRoadmapAuthorityV3Commission(p, floor(1), bad); e == nil {
			t.Fatal("invalid signer accepted")
		}
	}
}
