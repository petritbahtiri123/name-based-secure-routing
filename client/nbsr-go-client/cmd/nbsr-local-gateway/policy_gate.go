//go:build nbsr_local_runtime

package main

import (
	"context"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"sync"
	"time"
)

type activeGrant struct {
	grant  [32]byte
	cancel context.CancelFunc
}
type grantGate struct {
	mu      sync.Mutex
	next    uint64
	allowed map[[32]byte]bool
	active  map[uint64]activeGrant
	expiry  time.Time
	timer   *time.Timer
}

func (g *grantGate) permit(d [32]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return time.Now().Before(g.expiry) && g.allowed[d]
}
func (g *grantGate) attach(parent context.Context, d [32]byte) (context.Context, func(), bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !time.Now().Before(g.expiry) || !g.allowed[d] {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	if g.active == nil {
		g.active = make(map[uint64]activeGrant)
	}
	g.next++
	id := g.next
	g.active[id] = activeGrant{d, cancel}
	return ctx, func() { cancel(); g.mu.Lock(); delete(g.active, id); g.mu.Unlock() }, true
}
func (g *grantGate) apply(d authority.LocalRuntimeDecision) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.timer != nil {
		g.timer.Stop()
	}
	g.expiry = d.Expires
	g.allowed = make(map[[32]byte]bool, len(d.Grants))
	if time.Now().Before(g.expiry) {
		for _, k := range d.Grants {
			g.allowed[k] = true
		}
	}
	for id, a := range g.active {
		if !g.allowed[a.grant] {
			a.cancel()
			delete(g.active, id)
		}
	}
	if len(g.allowed) == 0 {
		return
	}
	g.timer = time.AfterFunc(time.Until(d.Expires), func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !g.expiry.Equal(d.Expires) {
			return
		}
		g.allowed = nil
		for id, a := range g.active {
			a.cancel()
			delete(g.active, id)
		}
	})
}
