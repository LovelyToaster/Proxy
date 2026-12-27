package session

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
)

func TestUDPConcurrentShutdown(t *testing.T) {
	backend, stop := context.WithCancel(t.Context())
	defer stop()
	var releases atomic.Int32
	listener := &capture.PacketListener{AcquireUDP: func(netip.AddrPort) (*capture.UDPFlow, error) {
		return &capture.UDPFlow{Context: backend, Release: func() { releases.Add(1) }}, nil
	}}
	entered := make(chan struct{})
	manager := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{Name: "socks", Outbound: config.Outbound{Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
			Network: config.Network{MaxUDPSessions: 1, ConnectTimeout: 5 * time.Second, UDPTimeout: time.Minute},
			Dialer: net.Dialer{ControlContext: func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
				close(entered)
				<-ctx.Done()
				return ctx.Err()
			}}}, nil
	})
	defer manager.Close()
	for range 3 {
		manager.submit(listener, netip.MustParseAddrPort("127.0.0.1:2345"), netip.MustParseAddrPort("192.0.2.1:1234"), []byte("held"))
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("dial never started")
	}
	if manager.Stats().PendingBytes == 0 {
		t.Fatal("expected queued bytes")
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, f := range []func(){stop, manager.Close, manager.Close} {
		wg.Go(func() { <-start; f() })
	}
	close(start)
	wg.Wait()
	if s := manager.Stats(); s.Active != 0 || s.PendingBytes != 0 || s.Drops.SessionExit != 3 || releases.Load() != 1 {
		t.Fatalf("releases=%d stats=%+v", releases.Load(), s)
	}
}
