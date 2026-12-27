package windivert

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

)

func (g *Capture) redirectTCP(p packet, address *[10]uint64, external bool) (checksumRequired, packetRewritten, packetConsumed bool) {
	flags := p.data[p.offset+13]
	if p.source.Port() == g.config.Port {
		g.mu.RLock()
		flow := g.reverse[p.target]
		if flow == nil {
			g.mu.RUnlock()
			return false, false, false
		}
		target, source, addr, isExternal := flow.key.target, flow.key.source, flow.address, flow.external
		g.mu.RUnlock()
		g.touchTCP(flow, flags, tcpFINProxy)
		needsCsum := !p.rewriteTCPIncremental(target, source)
		if isExternal {
			*address = externalReplyAddress(source.Addr().Is6())
		} else {
			*address = returnAddress(addr)
		}
		return needsCsum, true, false
	}
	key := flowKey{p.source, p.target}
	syn := flags&(tcpFlagSYN|tcpFlagACK|tcpFlagFIN|tcpFlagRST) == tcpFlagSYN
	sequence := binary.BigEndian.Uint32(p.data[p.offset+4:])

	g.mu.RLock()
	flow := g.tcp[key]
	if flow != nil && !(syn && flow.sequence != sequence) {
		alias, addr, isExternal := flow.alias, flow.address, flow.external
		g.mu.RUnlock()
		g.touchTCP(flow, flags, tcpFINClient)
		local := loopback(p.target.Addr())
		if isExternal {
			*address = loopbackInjectAddress(p.target.Addr().Is6(), g.loopbackIfIdx)
		} else if addr[1]&(1<<18) == 0 {
			local = key.source.Addr()
			*address = returnAddress(addr)
		}
		needsCsum := !p.rewriteTCPIncremental(alias, netip.AddrPortFrom(local, g.config.Port))
		return needsCsum, true, false
	}
	g.mu.RUnlock()

	// Established flows already have an ownership decision. Never enumerate the
	// system connection table for their data/ACK packets or unrelated old flows.
	if flow == nil && !syn {
		return false, false, false
	}
	if !g.selectedPacket(p, external) {
		return false, false, false
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	flow = g.tcp[key]
	if flow != nil && syn && flow.sequence != sequence {
		g.removeTCPFlowLocked(flow)
		flow = nil
	}
	if flow == nil {
		if !syn {
			// A connection established before capture started keeps its original route.
			return false, false, false
		}
		if len(g.tcp) >= g.flowLimit {
			g.flowEvents.tcpFull.Add(1)
			return false, false, g.config.Scope == "application" || isHostScope(g.config.Scope)
		}
		network := "tcp4"
		if p.source.Addr().Is6() {
			network = "tcp6"
		}
		local := loopback(p.source.Addr())
		if !external && address[1]&(1<<18) == 0 {
			local = p.source.Addr()
		}
		reservation, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			return false, false, g.config.Scope == "application" || isHostScope(g.config.Scope)
		}
		alias := reservation.Addr().(*net.TCPAddr).AddrPort()
		if !external && address[1]&(1<<18) == 0 {
			alias = netip.AddrPortFrom(p.target.Addr(), alias.Port())
		}
		flow = &tcpFlow{key: key, alias: alias, reservation: reservation, sequence: sequence, address: *address, external: external}
		g.tcp[key], g.reverse[alias] = flow, flow
	}
	now := time.Now()
	flow.touch(now)
	flow.observeClose(flags, tcpFINClient, now)
	local := loopback(p.target.Addr())
	if flow.external {
		*address = loopbackInjectAddress(p.target.Addr().Is6(), g.loopbackIfIdx)
	} else if flow.address[1]&(1<<18) == 0 {
		local = flow.key.source.Addr()
		*address = returnAddress(flow.address)
	}
	needsCsum := !p.rewriteTCPIncremental(flow.alias, netip.AddrPortFrom(local, g.config.Port))
	return needsCsum, true, false
}

func (g *Capture) touchTCP(flow *tcpFlow, flags byte, direction uint8) {
	now := time.Now()
	flow.touch(now)
	if flags&(tcpFlagFIN|tcpFlagRST) != 0 {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.tcp[flow.key] == flow {
			flow.observeClose(flags, direction, now)
		}
	}
}

func (g *Capture) removeTCPFlowLocked(flow *tcpFlow) {
	if g.tcp[flow.key] != flow {
		return
	}
	delete(g.tcp, flow.key)
	if g.reverse[flow.alias] == flow {
		delete(g.reverse, flow.alias)
	}
	flow.reservation.Close()
}

func (g *Capture) AcquireTCP(conn *net.TCPConn) (target, source netip.AddrPort, release func(), err error) {
	peer := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing.Load() {
		return netip.AddrPort{}, netip.AddrPort{}, nil, net.ErrClosed
	}
	flow := g.reverse[peer]
	if flow == nil || g.tcp[flow.key] != flow {
		return netip.AddrPort{}, netip.AddrPort{}, nil, errors.New("unknown WinDivert TCP alias")
	}
	if flow.accepted {
		return netip.AddrPort{}, netip.AddrPort{}, nil, errors.New("WinDivert TCP flow already accepted")
	}
	flow.accepted, flow.held = true, true
	return flow.key.target, flow.key.source, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.tcp[flow.key] == flow && g.reverse[peer] == flow && flow.held {
			flow.held = false
			flow.retireAt = time.Now().Add(tcpFlowDrain)
		}
	}, nil
}
