package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/packetbuf"
)

type Listener struct {
	net.Listener
	Destination   func(*net.TCPConn) (netip.AddrPort, error)
	AcquireTCP    func(*net.TCPConn) (TCPFlow, error)
	PrepareDialer func(*net.TCPConn, net.Dialer) (net.Dialer, error)
	KeepAlive     config.TCPKeepAlive
	Transparent   bool
}

type TCPFlow struct {
	Target  netip.AddrPort
	Source  netip.AddrPort
	Release func()
}

func (l Listener) AcceptedTCP(conn *net.TCPConn) (TCPFlow, error) {
	if l.AcquireTCP != nil {
		return l.AcquireTCP(conn)
	}
	target, err := l.Destination(conn)
	return TCPFlow{Target: target}, err
}

func effectiveTCPKeepAlive(opts ...config.TCPKeepAlive) config.TCPKeepAlive {
	if len(opts) > 0 {
		return opts[0]
	}
	return config.TCPKeepAlive{}
}

var ErrInvalidDatagram = errors.New("invalid captured UDP datagram")

const (
	StateOff             = "off"
	StateWaitingUpstream = "waiting_upstream"
	StateActive          = "active"
)

type Reply struct {
	Write func([]byte) error
	Close func()
}

type UDPFlow struct {
	Context context.Context
	Send    func(from netip.AddrPort, payload []byte) error
	Release func()
}

type PacketListener struct {
	*net.UDPConn
	closePacket     func() error
	Transparent     bool
	ReadPacket      func([]byte) (int, netip.AddrPort, netip.AddrPort, error)
	ReadOwnedPacket func() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error)
	Reply           func(peer, target netip.AddrPort) (Reply, error)
	AcquireUDP      func(peer netip.AddrPort) (*UDPFlow, error)
	KernelDrops     func() (uint64, error)
	CaptureDrops    func() (uint64, error)
}

func (p *PacketListener) BindUDP(peer netip.AddrPort) (*UDPFlow, error) {
	if p.AcquireUDP == nil {
		return nil, nil
	}
	return p.AcquireUDP(peer)
}

func (p *PacketListener) UDPReply(flow *UDPFlow, peer, target netip.AddrPort) (Reply, error) {
	if flow == nil {
		return p.Reply(peer, target)
	}
	if flow.Context.Err() != nil {
		return Reply{}, net.ErrClosed
	}
	return Reply{
		Write: func(payload []byte) error { return flow.Send(target, payload) },
		Close: func() {},
	}, nil
}

func (p *PacketListener) Close() error {
	if p.closePacket != nil {
		return p.closePacket()
	}
	return p.UDPConn.Close()
}

func ListenExplicitUDP(address, target netip.AddrPort) (*PacketListener, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(address))
	if err != nil {
		return nil, err
	}
	return &PacketListener{UDPConn: conn, ReadPacket: func(p []byte) (int, netip.AddrPort, netip.AddrPort, error) {
		n, peer, err := conn.ReadFromUDPAddrPort(p)
		return n, peer, target, err
	}, Reply: func(peer, _ netip.AddrPort) (Reply, error) {
		return Reply{Write: func(p []byte) error {
			_, err := conn.WriteToUDPAddrPort(p, peer)
			return err
		}, Close: func() {}}, nil
	}}, nil
}
