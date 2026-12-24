package capture

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/selfsocket"
)

func Listen(c config.Capture, keepAlive ...config.TCPKeepAlive) ([]Listener, error) {
	if c.Mode == "off" {
		return nil, nil
	}
	if c.Mode != "windivert" {
		return nil, errors.New("Windows capture requires capture.mode: windivert")
	}
	if err := config.ValidateCapture(c); err != nil {
		return nil, err
	}
	ka := effectiveTCPKeepAlive(keepAlive...)
	var listeners []Listener
	for _, family := range []struct {
		enabled          bool
		network, address string
	}{
		{c.IPv4, "tcp4", "127.0.0.1"}, {c.IPv6, "tcp6", "::1"},
	} {
		if !family.enabled {
			continue
		}
		if c.Scope == "application" || c.Scope == "global" || c.Scope == "gateway" {
			if family.network == "tcp4" {
				family.address = "0.0.0.0"
			} else {
				family.address = "::"
			}
		}
		var lc net.ListenConfig
		ka.ApplyToListenConfig(&lc)
		listener, err := lc.Listen(context.Background(), family.network, net.JoinHostPort(family.address, fmt.Sprint(c.Port)))
		if err != nil {
			for _, previous := range listeners {
				previous.Close()
			}
			return nil, err
		}
		entry := Listener{
			Listener:    listener,
			KeepAlive:   ka,
			Transparent: true,
			Destination: func(*net.TCPConn) (netip.AddrPort, error) {
				return netip.AddrPort{}, errors.New("WinDivert capture guard is not bound")
			},
		}
		listeners = append(listeners, entry)
	}
	return listeners, nil
}

func Start(c config.Capture, _ string, upstreams ...map[string]config.Outbound) (*Guard, error) {
	return StartResolved(c, "", nil, upstreams...)
}

func StartResolved(c config.Capture, _ string, resolver *net.Resolver, upstreams ...map[string]config.Outbound) (*Guard, error) {
	if c.Mode == "off" {
		return nil, nil
	}
	if c.Mode != "windivert" {
		return nil, errors.New("Windows capture requires capture.mode: windivert")
	}
	return startWindowsGuard(c, resolver, upstreams...)
}

func Dialer(c config.Capture, keepAlive ...config.TCPKeepAlive) net.Dialer {
	var dialer net.Dialer
	if c.Mode == "windivert" && (c.Scope == "global" || c.Scope == "gateway") {
		// Resolve upstream hostnames in this process, outside Windows DNS service forwarding.
		dialer = selfsocket.Dialer(net.Dialer{Resolver: &net.Resolver{PreferGo: true}})
	}
	effectiveTCPKeepAlive(keepAlive...).ApplyToDialer(&dialer)
	return dialer
}

func RunGuard(string) error {
	return errors.New("Windows WinDivert guard is managed by the capture handle")
}

func Cleanup(string) error {
	return errors.New("WinDivert capture cleanup is owned by the capture handle")
}

func ListenUDP(config.Capture) ([]*PacketListener, error) {
	return nil, nil
}

func GuardPackets(guard *Guard, c config.Capture) *PacketListener {
	if guard == nil || !c.UDP && !c.DNSHijack {
		return nil
	}
	return &PacketListener{
		Transparent: true, ReadPacket: guard.readPacket, ReadOwnedPacket: guard.readOwnedPacket, CaptureDrops: guard.udpDrops,
		closePacket: func() error { return nil },
		Reply: func(peer, target netip.AddrPort) (Reply, error) {
			backend, _ := guard.snapshot()
			if backend == nil {
				return Reply{}, net.ErrClosed
			}
			return Reply{Write: func(payload []byte) error { return backend.ReplyPacketFrom(peer, target, payload) }, Close: func() {}}, nil
		},
	}
}

func BindGuard(listeners []Listener, guard *Guard) {
	if guard == nil {
		return
	}
	for i := range listeners {
		if listeners[i].Transparent {
			listeners[i].Destination = guard.destination
			listeners[i].Source = guard.source
		}
	}
}

func GuardStats(guard *Guard) func() any {
	if guard == nil {
		return nil
	}
	return func() any {
		backend, _ := guard.snapshot()
		if backend == nil {
			return nil
		}
		return backend.PacketStats()
	}
}
