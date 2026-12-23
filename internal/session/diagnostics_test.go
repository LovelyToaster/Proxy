package session

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
)

func TestUDPDropReasonsAndSetupFailure(t *testing.T) {
	route := Route{Outbound: config.Outbound{Type: "http"}, Network: config.Network{ConnectTimeout: time.Second}}
	var routeErr error
	m := NewUDP(func(netip.AddrPort) (Route, error) { return route, routeErr })
	defer m.Close()
	addr := netip.MustParseAddrPort("127.0.0.1:1")
	listener := &capture.PacketListener{ReadPacket: func([]byte) (int, netip.AddrPort, netip.AddrPort, error) {
		return 0, addr, addr, capture.ErrInvalidDatagram
	}}
	// Submit one malformed datagram, then let the listener finish.
	read := listener.ReadPacket
	listener.ReadPacket = func(p []byte) (int, netip.AddrPort, netip.AddrPort, error) {
		listener.ReadPacket = func([]byte) (int, netip.AddrPort, netip.AddrPort, error) {
			return 0, addr, addr, net.ErrClosed
		}
		return read(p)
	}
	if err := m.Serve(listener, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	routeErr = errors.New("no route")
	m.submit(listener, addr, addr, nil)
	routeErr = nil
	m.submit(listener, addr, addr, nil)
	route.Network.MaxUDPSessions = 1
	m.submit(listener, addr, addr, nil)
	m.workers.Wait()
	if stats := m.Stats(); stats.Dropped != 4 || stats.Failed != 2 || stats.PendingBytes != 0 ||
		stats.Drops.InvalidInput != 1 || stats.Drops.NoRoute != 1 || stats.Drops.SessionLimit != 1 ||
		stats.Drops.SessionExit != 1 || stats.Failures.Open != 1 {
		t.Fatalf("unexpected accounting: %+v", stats)
	}
}

func TestDirectUDPFailureCounters(t *testing.T) {
	for _, local := range []struct{ network, ip string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		t.Run(local.network, func(t *testing.T) {
			target, err := net.ListenUDP(local.network, &net.UDPAddr{IP: net.ParseIP(local.ip)})
			if err != nil {
				t.Skipf("loopback unavailable: %v", err)
			}
			defer target.Close()
			destination := target.LocalAddr().(*net.UDPAddr).AddrPort()
			m := NewUDP(func(netip.AddrPort) (Route, error) {
				return Route{
					Name: "direct", Outbound: config.Outbound{Type: "direct"},
					Network: config.Network{MaxUDPSessions: 2, UDPTimeout: 400 * time.Millisecond},
				}, nil
			})
			defer m.Close()
			calls := 0
			listener := &capture.PacketListener{Reply: func(peer, target netip.AddrPort) (capture.Reply, error) {
				calls++
				if calls == 1 {
					return capture.Reply{}, errors.New("injected reply preparation failure")
				}
				return capture.Reply{
					Close: func() {},
					Write: func([]byte) error { return errors.New("injected reply write failure") },
				}, nil
			}}
			m.submit(listener, destination, destination, []byte("probe"))
			m.submit(listener, destination, destination, make([]byte, 65535))
			_ = target.SetReadDeadline(time.Now().Add(time.Second))
			var payload [16]byte
			n, source, err := target.ReadFromUDPAddrPort(payload[:])
			if err != nil || string(payload[:n]) != "probe" {
				t.Fatalf("probe: %s, %v", payload[:n], err)
			}
			for range 2 {
				if _, err := target.WriteToUDPAddrPort([]byte("reply"), source); err != nil {
					t.Fatal(err)
				}
			}
			m.workers.Wait()
			stats := m.Stats()
			if stats.Active != 0 || stats.PendingBytes != 0 || stats.Dropped != 0 || stats.Failed != 1 ||
				stats.Failures.Receive != 0 || stats.Failures.Send != 1 ||
				stats.Failures.ReplySetup != 1 || stats.Failures.ReplyWrite != 1 {
				t.Fatalf("failure accounting or idle cleanup: %+v", stats)
			}
		})
	}
}
