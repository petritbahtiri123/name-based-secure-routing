package proxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"nbsr.local/client/nbsr-go-client/internal/adapter"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/resolution"
)

// ServiceProxy pins one live mapping. The caller owns the store and the
// session opener. Only the opener can admit a grant and reserve stream credit.
type ServiceProxy struct {
	server  *Server
	router  *resolution.Router
	target  serviceTarget
	serving atomic.Bool
}

type serviceTarget struct {
	store *corestate.Store
	id    corestate.MappingID
	ready func() bool
}

func (s serviceTarget) MappingForTarget(name resolution.CanonicalName, port uint16) (corestate.MappingID, error) {
	m, err := s.store.LookupMapping(s.id)
	if err != nil || m.CanonicalName != name.String() || m.RouteIntent.Port != port || m.RouteIntent.Transport != "tcp" || !s.ready() {
		return 0, ErrUnresolvedTarget
	}
	return s.id, nil
}

// ListenService accepts only the two explicit local addresses from the
// single-instance profile. Port zero lets the local OS select a test port.
func ListenService(addr netip.AddrPort, store *corestate.Store, id corestate.MappingID, binding authority.RouteBinding, opener resolution.SecureRouteOpener, limits ServerLimits) (*ServiceProxy, error) {
	if store == nil {
		return nil, ErrUnresolvedTarget
	}
	m, err := store.LookupMapping(id)
	if err != nil || !resolution.MatchesBinding(m, binding) {
		return nil, ErrUnresolvedTarget
	}
	return listenService(addr, serviceTarget{store, id, binding.Ready}, opener, limits)
}

func listenService(addr netip.AddrPort, target serviceTarget, opener resolution.SecureRouteOpener, limits ServerLimits) (*ServiceProxy, error) {
	if addr.Addr() != netip.MustParseAddr("127.0.0.1") && addr.Addr() != netip.IPv6Loopback() {
		return nil, ErrInvalidServerLimits
	}
	if target.store == nil || target.id == 0 || target.ready == nil || !target.ready() {
		return nil, authority.ErrNotReady
	}
	m, err := target.store.LookupMapping(target.id)
	if err != nil || m.RouteIntent.Transport != "tcp" {
		return nil, ErrUnresolvedTarget
	}
	flows, err := resolution.NewFlowStore(resolution.FlowLimits{MaxEntries: limits.MaxConnections, MaxBytes: uint64(limits.MaxConnections) * 16})
	if err != nil {
		return nil, err
	}
	correlator, err := NewCorrelator(target, flows)
	if err != nil {
		return nil, err
	}
	router, err := resolution.NewRouter(target.store, flows, opener)
	if err != nil {
		return nil, err
	}
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	if err != nil {
		return nil, err
	}
	server, err := NewServer(listener, correlator, limits)
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	return &ServiceProxy{server: server, router: router, target: target}, nil
}

func (s *ServiceProxy) Addr() net.Addr { return s.server.listener.Addr() }
func (s *ServiceProxy) Close() error   { return s.server.Close() }

// AcceptRoute returns both ends to one owner only after admission succeeds.
// Callers close both ends. Closing the listener interrupts a pending Accept.
func (s *ServiceProxy) AcceptRoute(ctx context.Context) (adapter.CapturedFlow, *resolution.RoutedStream, error) {
	var stream *resolution.RoutedStream
	flow, err := s.server.accept(ctx, func(handshake context.Context, flow resolution.FlowContext) error {
		if err := handshake.Err(); err != nil {
			return err
		}
		if flow.MappingID != s.target.id || !s.target.ready() {
			return authority.ErrNotReady
		}
		var err error
		stream, err = s.router.OpenFlow(handshake, flow.LocalFlowID)
		if err != nil {
			return err
		}
		if _, err = s.target.store.LookupMapping(flow.MappingID); err != nil || !s.target.ready() {
			return authority.ErrNotReady
		}
		return nil
	})
	if err != nil && stream != nil {
		return adapter.CapturedFlow{}, nil, errors.Join(err, stream.Close())
	}
	return flow, stream, err
}

// ServeOne relays only a flow already admitted by the pinned mapping and the
// verified NBSR stream opener. It never dials a direct origin or fallback.
func (s *ServiceProxy) ServeOne(ctx context.Context) error {
	if s == nil || ctx == nil {
		return authority.ErrNotReady
	}
	flow, route, err := s.AcceptRoute(ctx)
	if err != nil {
		return err
	}
	return adapter.ForwardBounded(ctx, flow.Downstream, route)
}

// Serve owns this proxy for its local lifecycle. Connections rejected by
// admission do not stop other peers. Workers are bounded by Server's
// active connection cap; cancellation joins established relay streams.
func (s *ServiceProxy) Serve(ctx context.Context) error {
	if s == nil || ctx == nil || !s.serving.CompareAndSwap(false, true) {
		return authority.ErrNotReady
	}
	serveCtx, cancel := context.WithCancel(ctx)
	var active sync.WaitGroup
	stopAccept := context.AfterFunc(serveCtx, func() { _ = s.Close() })
	defer func() {
		cancel()
		stopAccept()
		_ = s.Close()
		active.Wait()
	}()
	for {
		flow, route, err := s.AcceptRoute(serveCtx)
		if err != nil {
			if serveCtx.Err() != nil {
				return serveCtx.Err()
			}
			var listenerErr *listenerAcceptError
			if errors.As(err, &listenerErr) || errors.Is(err, ErrFlowIDExhausted) {
				return err
			}
			continue
		}
		active.Add(1)
		go func() {
			defer active.Done()
			_ = adapter.ForwardBounded(serveCtx, flow.Downstream, route)
		}()
	}
}
