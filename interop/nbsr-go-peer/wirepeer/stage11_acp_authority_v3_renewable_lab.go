//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync"
	"time"
)

// One lease per verified owner. Control mutations serialize durable CAS
// independently of the gate's short cached traffic checks. Never hold either
// mutex across a source callback or application network operation.
type authorityV3RenewableGate struct {
	Store        authorityV3Store
	Profile      compactRetentionProfileV3
	Key          ed25519.PrivateKey
	refillDrop   func([32]byte, uint64) bool // nil except explicit isolated lost-ACK fixture
	control      sync.Mutex
	leases       [32]*renewalLabLease // guarded by liveLabGate.mu
	pendingFence [32]bool             // guarded by gate.mu, including ambiguous writes
	spent        [32]bool             // fail-closed even on ambiguous bind write
}

func (g *liveLabGate) authorizeAuthorityV3(parent context.Context, der []byte, tlsState tls.ConnectionState) (liveBinding, context.Context, func(), func([32]byte) bool, func(Envelope) bool, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.authorityV3Renewal
	device := sha256.Sum256(der)
	b, ok := g.pins[device]
	if r == nil || g.authorityV3Live == nil || !ok || !bytes.Equal(b.Leaf, der) || !g.authorityV3StaticPermitsLocked(b) || b.ACPOwner == nil {
		return liveBinding{}, nil, nil, nil, nil, false
	}
	i := authorityV3Index(r.Profile, *b.ACPOwner)
	row := g.authorityV3Live.State.rows()[i]
	cert, e := x509.ParseCertificate(der)
	if e != nil || row.HardDeadline > cert.NotAfter.Unix() || r.leases[i] != nil || r.spent[i] {
		return liveBinding{}, nil, nil, nil, nil, false
	}
	ctx, cancel := context.WithDeadline(parent, time.Unix(row.HardDeadline, 0))
	l := &renewalLabLease{original: b.Digest, current: b.Digest, device: device, proof: b.Proof, generation: 1, deadline: row.Deadline, hard: row.HardDeadline, ctx: ctx, cancel: cancel}
	r.leases[i] = l
	g.armAuthorityV3TimerLocked(r, i, l)
	release := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if r.leases[i] == l {
			l.timer.Stop()
			l.cancel()
			r.leases[i] = nil
		}
	}
	permit := func(d [32]byte) bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return d == l.original && r.leases[i] == l && l.ctx.Err() == nil && g.authorityV3Live != nil && g.authorityV3Live.State.allows(row.Owner, device, l.proof, l.current, time.Now().Unix(), false)
	}
	observed := func(reply Envelope) bool {
		if reply.SessionID == ([16]byte{}) || len(bytesValue(reply.Body[1])) != 16 || len(bytesValue(reply.Body[3])) != 32 || [32]byte(bytesValue(reply.Body[3])) != l.original {
			return false
		}
		channel := [16]byte(bytesValue(reply.Body[1]))
		if channel == ([16]byte{}) {
			return false
		}
		material, e := tlsState.ExportKeyingMaterial("EXPORTER-NBSR-Service-Channel-v2", renewalLabBindingContext(r.Profile.Installation, reply.SessionID, channel, l.original), 32)
		if e != nil || len(material) != 32 {
			return false
		}
		binding := sha256.Sum256(material)
		clear(material)
		r.control.Lock()
		defer r.control.Unlock()
		g.mu.Lock()
		if r.leases[i] != l || l.ctx.Err() != nil || r.spent[i] || g.authorityV3Live == nil {
			g.mu.Unlock()
			return false
		}
		prior := g.authorityV3Live.Pin
		r.spent[i] = true
		g.mu.Unlock()
		pin, e := r.Store.bindSession(r.Profile, prior, row.Owner, device, l.proof, l.original, binding, reply.SessionID, channel, time.Now().Unix(), r.Key)
		if e != nil {
			l.cancel()
			return false
		}
		st, e := r.Store.read(r.Profile, pin)
		if e != nil {
			l.cancel()
			return false
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.authorityV3Live.Pin != prior {
			l.cancel()
			return false
		}
		g.authorityV3Live = &authorityV3LiveGate{r.Profile, pin, st}
		g.revision = st.Revision
		if r.leases[i] != l || l.ctx.Err() != nil {
			return false
		}
		l.binding, l.session, l.channel = binding, reply.SessionID, channel
		return true
	}
	return b, ctx, release, permit, observed, true
}

// Signed terminal control is independent of the legacy authority. Cancel only
// the exact owner after successful durable CAS, preserving sibling streams.
func (g *liveLabGate) revokeAuthorityV3(t authorityV3Terminal) error {
	r := g.authorityV3Renewal
	if r == nil {
		return errLiveLab
	}
	r.control.Lock()
	defer r.control.Unlock()
	g.mu.Lock()
	if g.authorityV3Live == nil {
		g.mu.Unlock()
		return errLiveLab
	}
	prior := g.authorityV3Live.Pin
	// Validate the signed, exact target before any cancellation. A valid
	// terminal intent must fence even when durable storage is unavailable;
	// never advance the published revision or report success until readback.
	b := t.Body
	cached := g.authorityV3Live.State
	i := authorityV3Index(r.Profile, b.Owner)
	next, ok := compactRevisionAdvance(cached.Revision, compactV3MaxRevision, compactV3TerminalRevisionReserve, true)
	if i < 0 || !ok || b.Profile != cached.Profile || b.Prior != prior || b.Revision != next || cached.rows()[i].Terminal || b.Current != cached.rows()[i].Current || b.Pending != cached.rows()[i].Pending.Successor || !authorityV3Verify(authorityV3TerminalDomain, b, t.Signature, r.Profile.Operator, renewalLabMaxBody) {
		g.mu.Unlock()
		return errLiveLab
	}
	r.spent[i] = true
	if l := r.leases[i]; l != nil {
		l.timer.Stop()
		l.cancel()
	}
	g.mu.Unlock()
	pin, e := r.Store.revoke(r.Profile, prior, t, r.Key)
	if e != nil {
		return e
	}
	st, e := r.Store.read(r.Profile, pin)
	if e != nil {
		return e
	}
	if !st.rows()[i].Terminal {
		return errLiveLab
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authorityV3Live.Pin != prior {
		return errLiveLab
	}
	g.authorityV3Live = &authorityV3LiveGate{r.Profile, pin, st}
	g.revision = st.Revision
	return nil
}

// A stale timer from a predecessor must not cancel a confirmed successor.
func (g *liveLabGate) armAuthorityV3TimerLocked(r *authorityV3RenewableGate, i int, l *renewalLabLease) {
	if l.timer != nil {
		l.timer.Stop()
	}
	gen, deadline := l.generation, l.deadline
	l.timer = time.AfterFunc(time.Until(time.Unix(deadline, 0)), func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if r.leases[i] == l && l.generation == gen && l.deadline == deadline {
			if time.Now().Unix() >= deadline {
				l.cancel()
			} else if l.ctx.Err() == nil {
				g.armAuthorityV3TimerLocked(r, i, l)
			}
		}
	})
}

// Fresh use is separately fenced before a durable prepare. Ongoing traffic
// continues only under the exact prior lease while its deadline remains live.
func (g *liveLabGate) authorityV3FreshUse(d [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.authorityV3Renewal
	if r == nil || g.authorityV3Live == nil {
		return false
	}
	for i, l := range r.leases {
		if l != nil && l.original == d && !r.pendingFence[i] && l.ctx.Err() == nil {
			row := g.authorityV3Live.State.rows()[i]
			return g.authorityV3Live.State.allows(row.Owner, l.device, l.proof, l.current, time.Now().Unix(), true)
		}
	}
	return false
}

type authorityV3SourceConfirm func(context.Context, string, RoadmapAuthorityV3Profile, [32]byte, RoadmapAuthorityV3Applied, RoadmapAuthorityV3Decision) (RoadmapAuthorityV3Outcome, RoadmapACPRetentionFloorV2, error)

// The gateway consumes an actual issuer-signed grant, never creates one.
// Source commit happens outside the control lock; exact pin/lease, time and
// signed outcome must still match before successor activation.
func (g *liveLabGate) renewAuthorityV3(ctx context.Context, peer [32]byte, signed renewalLabSignedRequest, wire []byte, source authorityV3SourceConfirm) (authorityV3Outcome, error) {
	var zero authorityV3Outcome
	r := g.authorityV3Renewal
	if r == nil || ctx == nil || ctx.Err() != nil || source == nil {
		return zero, fmt.Errorf("renewal context unavailable: %w", errLiveLab)
	}
	req := signed.Body
	now := time.Now()
	if req.Device != peer || req.Installation != r.Profile.Installation || req.Service != r.Profile.Service || req.Seconds == 0 || req.Seconds > uint64(splitMultiMaxGrantTTL/time.Second) || req.Request == ([16]byte{}) {
		return zero, fmt.Errorf("renewal request rejected: %w", errLiveLab)
	}
	msg, e := renewalLabSigningBytes(renewalLabRequestDomain, req)
	if e != nil || !ed25519.Verify(req.Proof[:], msg, signed.Signature[:]) {
		return zero, fmt.Errorf("renewal signature rejected: %w", errLiveLab)
	}
	candidate, e := verifyACPCandidate(wire, ed25519.PublicKey(r.Profile.Issuer[:]), g.routeScope(), r.Profile.Policy, req.Proof, now)
	if e != nil {
		return zero, fmt.Errorf("validate issuer candidate: %w", e)
	}
	r.control.Lock()
	g.mu.Lock()
	if g.authorityV3Live == nil {
		g.mu.Unlock()
		r.control.Unlock()
		return zero, fmt.Errorf("live authority unavailable: %w", errLiveLab)
	}
	cached := g.authorityV3Live
	i := -1
	var l *renewalLabLease
	for j, row := range cached.State.rows() {
		if row.Pending != (acpSuccessorDecision{}) {
			g.mu.Unlock()
			r.control.Unlock()
			return zero, fmt.Errorf("pending authority decision exists: %w", errLiveLab)
		}
		if row.Device == peer && row.Owner != ([32]byte{}) {
			i = j
			l = r.leases[j]
		}
	}
	if i < 0 || l == nil || l.ctx.Err() != nil || r.pendingFence[i] || l.binding == ([32]byte{}) || req.Session != l.session || req.Channel != l.channel || req.Binding != l.binding || req.Proof != l.proof || req.Generation != l.generation || req.Previous != l.current {
		g.mu.Unlock()
		r.control.Unlock()
		return zero, fmt.Errorf("bound lease mismatch: %w", errLiveLab)
	}
	row := cached.State.rows()[i]
	now = time.Now()
	d := acpSuccessorDecision{Request: req, Owner: row.Owner, Successor: candidate.Digest, Generation: req.Generation + 1, Revision: cached.State.Revision + 1, IssuedAt: candidate.NotBefore, Deadline: int64(candidate.ExpiresAt)}
	if !authorityV3DecisionValid(r.Profile, d) || !authorityV3Matches(row, d) || !cached.State.allows(row.Owner, l.device, l.proof, l.current, now.Unix(), true) || d.IssuedAt > uint64(now.Unix()) || d.Deadline-now.Unix() > int64(req.Seconds) {
		g.mu.Unlock()
		r.control.Unlock()
		return zero, fmt.Errorf("successor policy/time validation refused: %w", errLiveLab)
	}
	for off := 0; off < len(cached.State.Replay); off += authorityV3ReplayWidth {
		if [16]byte(cached.State.Replay[off+1:off+17]) == req.Request || [32]byte(cached.State.Replay[off+17:off+49]) == d.Successor {
			g.mu.Unlock()
			r.control.Unlock()
			return zero, fmt.Errorf("renewal replay rejected: %w", errLiveLab)
		}
	}
	prior := cached.Pin
	oldDeadline := l.deadline
	r.pendingFence[i] = true
	g.mu.Unlock()
	applied, pin, e := r.Store.prepare(r.Profile, prior, d, signed, now.Unix(), r.Key)
	if e != nil {
		l.cancel()
		r.control.Unlock()
		return zero, fmt.Errorf("prepare durable gateway checkpoint: %w", e)
	}
	st, e := r.Store.read(r.Profile, pin)
	if e != nil {
		l.cancel()
		r.control.Unlock()
		return zero, fmt.Errorf("read prepared gateway checkpoint: %w", e)
	}
	g.mu.Lock()
	if g.authorityV3Live.Pin != prior {
		g.mu.Unlock()
		l.cancel()
		r.control.Unlock()
		return zero, fmt.Errorf("gateway pin changed after prepare: %w", errLiveLab)
	}
	g.authorityV3Live = &authorityV3LiveGate{r.Profile, pin, st}
	g.revision = st.Revision
	live := r.leases[i] == l && l.ctx.Err() == nil
	g.mu.Unlock()
	r.control.Unlock()
	if !live {
		l.cancel()
		return zero, fmt.Errorf("lease no longer live after prepare: %w", errLiveLab)
	}
	sourceCtx, cancel := context.WithDeadline(ctx, time.Unix(oldDeadline, 0))
	stop := context.AfterFunc(l.ctx, cancel)
	outcome, floor, e := source(sourceCtx, r.Store.Dir, r.Profile, pin, applied, d)
	sourceErr := sourceCtx.Err()
	stop()
	cancel()
	if e != nil || sourceErr != nil || outcome.Body.Applied != applied || !verifyAuthorityV3Outcome(r.Profile, outcome, floor) {
		l.cancel()
		return zero, fmt.Errorf("source confirmation refused (callback_error=%t, context_done=%t, applied_mismatch=%t): %w", e != nil, sourceErr != nil, outcome.Body.Applied != applied, errLiveLab)
	}
	r.control.Lock()
	defer r.control.Unlock()
	g.mu.Lock()
	if g.authorityV3Live == nil || g.authorityV3Live.Pin != pin || r.leases[i] != l || l.ctx.Err() != nil || !r.pendingFence[i] || time.Now().Unix() >= oldDeadline {
		g.mu.Unlock()
		l.cancel()
		return zero, fmt.Errorf("lease or pin changed before commit: %w", errLiveLab)
	}
	g.mu.Unlock()
	committed, e := r.Store.confirm(r.Profile, pin, outcome, floor, time.Now().Unix(), r.Key)
	if e != nil {
		l.cancel()
		return zero, fmt.Errorf("commit confirmed gateway checkpoint: %w", e)
	}
	st, e = r.Store.read(r.Profile, committed)
	if e != nil {
		l.cancel()
		return zero, fmt.Errorf("read committed gateway checkpoint: %w", e)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.authorityV3Live.Pin != pin {
		l.cancel()
		return zero, fmt.Errorf("gateway pin changed after commit: %w", errLiveLab)
	}
	g.authorityV3Live = &authorityV3LiveGate{r.Profile, committed, st}
	g.revision = st.Revision
	if r.leases[i] != l || l.ctx.Err() != nil || time.Now().Unix() >= oldDeadline {
		l.cancel()
		return zero, fmt.Errorf("lease no longer live after commit: %w", errLiveLab)
	}
	l.current, l.generation, l.deadline = d.Successor, d.Generation, d.Deadline
	r.pendingFence[i] = false
	g.armAuthorityV3TimerLocked(r, i, l)
	return outcome, nil
}
