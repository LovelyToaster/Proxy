package windivert

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"proxy.local/m0/internal/monotime"
	"proxy.local/m0/internal/packetbuf"
)

func tokenPeer(cookie uint64) netip.AddrPort {
	addr := [16]byte{0xfd}
	binary.BigEndian.PutUint64(addr[8:], cookie)
	return netip.AddrPortFrom(netip.AddrFrom16(addr), 1)
}

func (g *Capture) udpFlowLocked(peer netip.AddrPort) (*udpFlow, error) {
	if g.closing.Load() {
		return nil, net.ErrClosed
	}
	if !peer.Addr().Is6() {
		return nil, errors.New("invalid UDP flow token")
	}
	addr := peer.Addr().As16()
	cookie := binary.BigEndian.Uint64(addr[8:])
	if peer != tokenPeer(cookie) {
		return nil, errors.New("invalid UDP flow token")
	}
	flow := g.tokens[cookie]
	if flow == nil {
		g.flowEvents.expiredTokens.Add(1)
		return nil, errors.New("expired UDP flow token")
	}
	return flow, nil
}

func (g *Capture) AcquireUDP(peer netip.AddrPort) (context.Context, func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	flow, err := g.udpFlowLocked(peer)
	if err != nil {
		return nil, nil, err
	}
	flow.holders++
	released := false
	return g.udpContext, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !released {
			flow.holders--
			released = true
		}
	}, nil
}

func (g *Capture) queueUDP(p packet, address [10]uint64, external bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	flow := g.udp[p.source]
	if flow == nil {
		if len(g.udp) >= g.flowLimit {
			g.flowEvents.udpFull.Add(1)
			g.drops.Add(1)
			return true
		}
		flow = &udpFlow{source: p.source, cookie: udpTokenSequence.Add(1)}
		g.udp[p.source], g.tokens[flow.cookie] = flow, flow
	}
	flow.lastTarget = p.target
	flow.seen = monotime.Tick(time.Now())
	flow.template = makeUDPHeaderTemplate(p.data, p.source.Addr().Is6())
	flow.address = address
	flow.external = external
	pkt := packetbuf.CopyWithHeadroom(p.data[p.payload:], packetbuf.SOCKS5Headroom)
	select {
	case g.packets <- datagram{buf: pkt, peer: tokenPeer(flow.cookie), target: p.target}:
	default:
		pkt.Release()
		g.drops.Add(1)
	}
	return true
}

func (g *Capture) ReadPacket(data []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-g.packets
	if !ok {
		return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	defer p.buf.Release()
	if p.buf.Len() > len(data) {
		return 0, netip.AddrPort{}, netip.AddrPort{}, errors.New("captured UDP payload too large")
	}
	copied := copy(data, p.buf.Bytes())
	return copied, p.peer, p.target, nil
}

// ReadOwnedPacket receives a captured UDP datagram along with ownership of its pooled buffer.
// The caller becomes the sole owner and must call Release on the returned buffer.
func (g *Capture) ReadOwnedPacket() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-g.packets
	if !ok {
		return packetbuf.Buffer{}, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	return p.buf, p.peer, p.target, nil
}

func (g *Capture) ReplyPacket(peer netip.AddrPort, payload []byte) error {
	return g.ReplyPacketFrom(peer, netip.AddrPort{}, payload)
}

func (g *Capture) ReplyPacketFrom(peer, from netip.AddrPort, payload []byte) error {
	if g.closing.Load() {
		return net.ErrClosed
	}
	if len(payload) > 65507 {
		return errors.New("UDP response too large")
	}
	g.mu.Lock()
	flow, err := g.udpFlowLocked(peer)
	if err != nil {
		g.mu.Unlock()
		return err
	}
	tpl := flow.template
	address, source := returnAddress(flow.address), flow.source
	if flow.external {
		address = externalReplyAddress(source.Addr().Is6())
	}
	if !from.IsValid() {
		from = flow.lastTarget
	}
	flow.seen = monotime.Tick(time.Now())
	g.mu.Unlock()
	buf, err := buildUDPResponse(tpl, from, source, payload)
	if err != nil {
		return err
	}
	defer buf.Release()
	return g.send(buf.Bytes(), &address, true)
}
