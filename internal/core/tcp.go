package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/outbound"
	"proxy.local/m0/internal/stream"
)

func (s *state) serveTCP(ctx context.Context, listener capture.Listener, workers *sync.WaitGroup) error {
	for {
		in, err := listener.Accept()
		if err != nil {
			return err
		}
		tcp := in.(*net.TCPConn)
		flow, err := listener.AcceptedTCP(tcp)
		if err != nil {
			tcp.Close()
			s.tcpRoutingFailed.Add(1)
			logging.Warnf("TCP destination: %v", err)
			continue
		}
		target := flow.Target
		closeTCP := func() {
			tcp.Close()
			if flow.Release != nil {
				flow.Release()
			}
		}

		snap := s.loadSnapshot()
		if !snap.cfg.Network.TCPKeepAlive.Equal(listener.KeepAlive) {
			if err := snap.cfg.Network.TCPKeepAlive.ApplyToConn(tcp); err != nil {
				logging.Warnf("TCP keepalive: %v", err)
			}
		}
		isDNS := listener.Transparent && target.Port() == 53 && s.dns != nil
		name := "dns"
		if !isDNS {
			name, err = snap.routes.Select(target, "tcp")
		}
		if err != nil {
			closeTCP()
			s.tcpRoutingFailed.Add(1)
			logging.Warnf("TCP routing: %v", err)
			continue
		}
		network := snap.cfg.Network
		source := tcp.RemoteAddr().String()
		if flow.Source.IsValid() {
			source = flow.Source.String()
		}
		logging.Debugf("TCP accept %s -> %s via %s", source, target, name)

		s.mu.Lock()
		if len(s.active) >= snap.cfg.Network.MaxConnections {
			s.tcpRejected.Add(1)
			now := time.Now()
			warn := now.Sub(s.lastRejectWarning) >= time.Second
			if warn {
				s.lastRejectWarning = now
			}
			s.mu.Unlock()
			closeTCP()
			if warn {
				logging.Warnf("TCP connection limit reached (max=%d)", snap.cfg.Network.MaxConnections)
			}
			continue
		}
		s.nextID++
		id := s.nextID
		s.active[id] = connection{id, source, target, name, snap.generation, time.Now()}
		if s.statsStore != nil {
			s.statsStore.ObserveTCPActive(len(s.active))
		}
		s.mu.Unlock()

		workers.Go(func() {
			defer closeTCP()
			defer func() {
				s.mu.Lock()
				delete(s.active, id)
				if s.statsStore != nil {
					s.statsStore.ObserveTCPActive(len(s.active))
				}
				s.mu.Unlock()
			}()
			stopClient := context.AfterFunc(ctx, func() { tcp.Close() })
			defer stopClient()
			if isDNS {
				s.dns.HandleStream(tcp)
				return
			}
			dialer := snap.dialer
			if listener.PrepareDialer != nil {
				var err error
				dialer, err = listener.PrepareDialer(tcp, dialer)
				if err != nil {
					if ctx.Err() == nil {
						s.tcpPrepareFailed.Add(1)
						s.mu.Lock()
						if s.tcpOutboundFailed == nil {
							s.tcpOutboundFailed = make(map[string]uint64)
						}
						s.tcpOutboundFailed[name]++
						s.mu.Unlock()
						logging.Warnf("TCP redirect records: %v", err)
					}
					return
				}
			}
			upstream, dialedTarget, err := s.dialTCPOutbound(ctx, snap, dialer, name, target)
			if err != nil {
				if ctx.Err() == nil {
					s.tcpDialFailed.Add(1)
					s.mu.Lock()
					if s.tcpOutboundFailed == nil {
						s.tcpOutboundFailed = make(map[string]uint64)
					}
					s.tcpOutboundFailed[name]++
					s.mu.Unlock()
					logging.Warnf("TCP dial %s via %s: %v", target, name, err)
				}
				return
			}
			if dialedTarget != target {
				logging.Debugf("TCP dial %s fell back to %s via %s", target, dialedTarget, name)
			}
			defer upstream.Close()
			stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
			defer stopUpstream()
			s.mu.Lock()
			s.connected[name]++
			s.mu.Unlock()
			if dialedTarget.Addr().Unmap().Is6() {
				s.tcpIPv6.Add(1)
			} else {
				s.tcpIPv4.Add(1)
			}
			if err := stream.Relay(tcp, upstream, network.IdleTimeout); err != nil && ctx.Err() == nil {
				s.tcpRelayFailed.Add(1)
				s.mu.Lock()
				if s.tcpOutboundRelayFailed == nil {
					s.tcpOutboundRelayFailed = make(map[string]uint64)
				}
				s.tcpOutboundRelayFailed[name]++
				s.mu.Unlock()
				logging.Warnf("TCP relay %s via %s: %v", target, name, err)
			}
		})
	}
}

func (s *state) dialTCPOutbound(
	ctx context.Context,
	snap *routeSnapshot,
	dialer net.Dialer,
	routeName string,
	target netip.AddrPort,
) (stream.Conn, netip.AddrPort, error) {
	proxy, network := snap.cfg.Outbounds[routeName], snap.cfg.Network
	if proxy.Type != "direct" || !network.IsIPv6FallbackEnabled() || s.dns == nil {
		conn, err := outbound.Dial(ctx, dialer, proxy, target, network.ConnectTimeout)
		return conn, target, err
	}
	addr := target.Addr().Unmap()
	if !addr.IsValid() || !addr.Is6() {
		conn, err := outbound.Dial(ctx, dialer, proxy, target, network.ConnectTimeout)
		return conn, target, err
	}

	s.ipv6Attempts.Add(1)
	deadline := time.Now().Add(network.ConnectTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	lookupCtx, cancelLookup := context.WithDeadline(ctx, deadline)
	candIPs := s.dns.FallbackIPv4s(lookupCtx, addr, snap.dialer.Resolver)
	cancelLookup()

	var fallbacks []netip.AddrPort
	for _, v4 := range candIPs {
		cand := netip.AddrPortFrom(v4, target.Port())
		if candRoute, err := snap.routes.Select(cand, "tcp"); err != nil || candRoute != routeName {
			continue
		}
		fallbacks = append(fallbacks, cand)
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, netip.AddrPort{}, context.DeadlineExceeded
	}
	conn, dialedTarget, err := outbound.DialWithFallback(ctx, dialer, proxy, target, fallbacks, network.EffectiveIPv6FallbackDelay(), remaining)
	if err == nil && dialedTarget != target && dialedTarget.Addr().Unmap().Is4() {
		s.ipv6Fallbacks.Add(1)
	}
	return conn, dialedTarget, err
}
