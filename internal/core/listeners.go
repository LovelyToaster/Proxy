package core

import (
	"context"
	"net"
	"net/netip"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
)

func openListeners(cfg config.Config) ([]capture.Listener, error) {
	ka := cfg.Network.TCPKeepAlive
	listeners, err := capture.Listen(cfg.Capture, ka)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ka.ApplyToListenConfig(&lc)
	for _, item := range cfg.Listeners {
		if item.Network != "tcp" {
			continue
		}
		listener, err := lc.Listen(context.Background(), "tcp", item.Address.String())
		if err != nil {
			closeListeners(listeners)
			return nil, err
		}
		listeners = append(listeners, capture.Listener{
			Listener:    listener,
			KeepAlive:   ka,
			Destination: func(*net.TCPConn) (netip.AddrPort, error) { return item.Target, nil },
		})
	}
	return listeners, nil
}

func openPackets(cfg config.Config) ([]*capture.PacketListener, error) {
	listeners, err := capture.ListenUDP(cfg.Capture)
	if err != nil {
		return nil, err
	}
	for _, item := range cfg.Listeners {
		if item.Network != "udp" {
			continue
		}
		listener, err := capture.ListenExplicitUDP(item.Address, item.Target)
		if err != nil {
			closePackets(listeners)
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func closePackets(listeners []*capture.PacketListener) {
	for _, listener := range listeners {
		listener.Close()
	}
}

func closeListeners(listeners []capture.Listener) {
	for _, listener := range listeners {
		listener.Close()
	}
}
