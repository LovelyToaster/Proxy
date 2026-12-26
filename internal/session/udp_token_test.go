package session

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
)

func TestUDPTokenDirectTargetsAndBackendStop(t *testing.T) {
	backend, stop := context.WithCancel(t.Context())
	defer stop()
	var acquired atomic.Int32
	released := make(chan struct{})
	replies := make(chan netip.AddrPort, 2)
	listener := &capture.PacketListener{AcquireUDP: func(netip.AddrPort) (*capture.UDPFlow, error) {
		acquired.Add(1)
		return &capture.UDPFlow{
			Context: backend, Release: func() { close(released) },
			Send: func(from netip.AddrPort, _ []byte) error { replies <- from; return nil },
		}, nil
	}}
	manager := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{Name: "direct", Outbound: config.Outbound{Type: "direct"}, Network: config.Network{MaxUDPSessions: 2, UDPTimeout: 10 * time.Minute}}, nil
	})
	defer manager.Close()
	peer := netip.MustParseAddrPort("[fd00::1]:1")
	var mapped netip.AddrPort
	for range 2 {
		remote, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer remote.Close()
		addr := remote.LocalAddr().(*net.UDPAddr).AddrPort()
		manager.submit(listener, peer, addr, []byte("ping"))
		_ = remote.SetDeadline(time.Now().Add(time.Second))
		_, source, err := remote.ReadFromUDPAddrPort(make([]byte, 4))
		if err != nil {
			t.Fatal(err)
		}
		if mapped.IsValid() && source != mapped {
			t.Fatalf("second target used UDP endpoint %s, want %s", source, mapped)
		}
		mapped = source
		if _, err := remote.WriteToUDPAddrPort([]byte("pong"), source); err != nil {
			t.Fatal(err)
		}
		select {
		case from := <-replies:
			if from != addr {
				t.Fatalf("reply source = %s, want %s", from, addr)
			}
		case <-time.After(time.Second):
			t.Fatal("bound UDP reply did not arrive")
		}
	}
	if n := acquired.Load(); n != 1 {
		t.Fatalf("one direct association acquired the token %d times", n)
	}
	stop()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("backend stop did not release its direct session")
	}
	if stats := manager.Stats(); stats.Active != 0 || stats.PendingBytes != 0 {
		t.Fatalf("resources retained after backend stop: %+v", stats)
	}
}

func TestUDPTokenQueueAndDialFailure(t *testing.T) {
	backend, stop := context.WithCancel(t.Context())
	defer stop()
	var acquired atomic.Int32
	released := make(chan struct{})
	listener := &capture.PacketListener{AcquireUDP: func(netip.AddrPort) (*capture.UDPFlow, error) {
		acquired.Add(1)
		return &capture.UDPFlow{Context: backend, Release: func() { close(released) }}, nil
	}}
	manager := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{
			Name: "socks", Outbound: config.Outbound{Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
			Network: config.Network{MaxUDPSessions: 1, ConnectTimeout: 5 * time.Second, UDPTimeout: time.Minute},
			Dialer: net.Dialer{ControlContext: func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
				<-ctx.Done()
				return ctx.Err()
			}},
		}, nil
	})
	defer manager.Close()
	peer, target := netip.MustParseAddrPort("[fd00::1]:1"), netip.MustParseAddrPort("192.0.2.1:1234")
	for range queueSize + 1 {
		manager.submit(listener, peer, target, []byte("queued"))
	}
	if n := acquired.Load(); n != 1 || manager.Stats().Drops.QueueFull != 1 {
		t.Fatalf("queue rejection acquired %d tokens, stats %+v", n, manager.Stats())
	}
	stop()
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("failed SOCKS5 dial did not release its token")
	}
	if stats := manager.Stats(); stats.Active != 0 || stats.PendingBytes != 0 || stats.Drops.SessionExit != queueSize {
		t.Fatalf("resources retained after the dial failed: %+v", stats)
	}
}
