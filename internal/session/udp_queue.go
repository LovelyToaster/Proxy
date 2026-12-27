package session

import (
	"log/slog"
	"net/netip"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/packetbuf"
)

func (m *UDP) submit(listener *capture.PacketListener, peer, target netip.AddrPort, payload []byte) {
	var lookup RouteLookup
	if m.newLookup != nil {
		lookup = m.newLookup()
	}
	m.submitWithLookup(lookup, listener, peer, target, payload)
}

// 提交即转移所有权。入队前失败由本函数释放，入队后由会话消费或退出时清理并归还预算。
func (m *UDP) submitOwnedWithLookup(lookup RouteLookup, listener *capture.PacketListener, peer, target netip.AddrPort, pkt packetbuf.Buffer) {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	var route *Route
	var err error
	if lookup != nil {
		route, err = lookup.Resolve(target)
	} else {
		var resolved Route
		resolved, err = m.resolve(target)
		route = &resolved
	}
	if err != nil {
		pkt.Release()
		m.noRoute.Add(1)
		m.failed.Add(1)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// All producers hold mu. Consumers can only decrease the pending charge.
	charge := pkt.ClassSize()
	if m.pendingBytes.Load()+int64(charge) > maxPendingBytes {
		pkt.Release()
		m.budgetDropped.Add(1)
		return
	}
	selected, err := m.selectSessionLocked(listener, peer, target, route)
	if err != nil {
		pkt.Release()
		m.failed.Add(1)
		if m.recordFailure(&m.replySetupFailure, err) {
			m.openedFailed[route.Name]++
		}
		return
	}
	if selected == nil {
		pkt.Release()
		m.sessionLimit.Add(1)
		return
	}
	packets := selected.packets
	if len(packets) == cap(packets) {
		pkt.Release()
		m.queueFull.Add(1)
		return
	}
	if logging.Default.Enabled(m.ctx, slog.LevelDebug) {
		logging.Debugf("UDP enqueue %s: rule=%s selected=%s generation=%d actual=%s generation=%d",
			target, route.Selected, route.Name, route.Generation, selected.outbound, selected.generation)
	}
	m.pendingBytes.Add(int64(charge))
	packets <- udpPacket{buf: pkt, target: target}
}

func (m *UDP) selectSessionLocked(listener *capture.PacketListener, peer, target netip.AddrPort, route *Route) (*association, error) {
	var err error
	if route.Outbound.Type == "direct" {
		k := directKey{listener: listener, peer: peer, outbound: route.Name, v6: target.Addr().Is6()}
		a := m.directSessions[k]
		if a == nil && len(m.sessions)+len(m.directSessions) < route.Network.MaxUDPSessions {
			a, err = newAssociation(listener, peer, route)
			if err != nil {
				return nil, err
			}
			m.directSessions[k] = a
			m.notifyActiveLocked()
			// Only the new worker needs a heap-backed copy of the route.
			initial := *route
			m.workers.Go(func() { m.runDirect(k, a, initial) })
		}
		return a, nil
	}
	k := flow{listener: listener, peer: peer, target: target}
	a := m.sessions[k]
	if a == nil && len(m.sessions)+len(m.directSessions) < route.Network.MaxUDPSessions {
		a, err = newAssociation(listener, peer, route)
		if err != nil {
			return nil, err
		}
		m.sessions[k] = a
		m.notifyActiveLocked()
		initial := *route
		m.workers.Go(func() { m.run(k, a, initial) })
	}
	return a, nil
}

func (m *UDP) submitWithLookup(lookup RouteLookup, listener *capture.PacketListener, peer, target netip.AddrPort, payload []byte) {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	var route *Route
	var err error
	if lookup != nil {
		route, err = lookup.Resolve(target)
	} else {
		var resolved Route
		resolved, err = m.resolve(target)
		route = &resolved
	}
	if err != nil {
		m.noRoute.Add(1)
		m.failed.Add(1)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// All producers hold mu. Consumers can only decrease the pending charge.
	charge := packetbuf.ClassSize(len(payload))
	if m.pendingBytes.Load()+int64(charge) > maxPendingBytes {
		m.budgetDropped.Add(1)
		return
	}
	selected, err := m.selectSessionLocked(listener, peer, target, route)
	if err != nil {
		m.failed.Add(1)
		if m.recordFailure(&m.replySetupFailure, err) {
			m.openedFailed[route.Name]++
		}
		return
	}
	if selected == nil {
		m.sessionLimit.Add(1)
		return
	}
	packets := selected.packets
	if len(packets) == cap(packets) {
		m.queueFull.Add(1)
		return
	}
	if logging.Default.Enabled(m.ctx, slog.LevelDebug) {
		logging.Debugf("UDP enqueue %s: rule=%s selected=%s generation=%d actual=%s generation=%d",
			target, route.Selected, route.Name, route.Generation, selected.outbound, selected.generation)
	}
	m.pendingBytes.Add(int64(charge))
	buf := packetbuf.CopyWithHeadroom(payload, packetbuf.SOCKS5Headroom)
	packets <- udpPacket{buf: buf, target: target}
}
