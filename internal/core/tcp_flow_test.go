package core

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/routing"
)

func TestTCPFlowLifetimeRelease(t *testing.T) {
	for _, step := range []string{"routing failure", "connection limit", "prepare failure", "dial failure", "normal exit", "shutdown"} {
		t.Run(step, func(t *testing.T) {
			echo := startEchoIPv4(t)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cfg := config.Config{
				Network:   config.Network{MaxConnections: 1, ConnectTimeout: time.Second, IdleTimeout: config.DefaultIdleTimeout},
				Outbounds: map[string]config.Outbound{"direct": {Type: "direct"}},
				Routing:   config.Routing{Rules: []config.Rule{{Outbound: "direct"}}},
			}
			if step == "routing failure" {
				cfg.Routing.Rules = nil
			}
			if step == "shutdown" {
				cfg.Network.IdleTimeout = 0
			}
			routes, err := routing.Open(cfg.Routing)
			if err != nil {
				listener.Close()
				t.Fatal(err)
			}
			defer routes.Close()
			s := state{cfg: cfg, routes: routes, active: make(map[uint64]connection), connected: make(map[string]uint64)}
			s.snap.Store(s.buildRouteSnapshot(cfg, routes, 1))
			if step == "connection limit" {
				s.active[1] = connection{}
			}
			released := make(chan struct{})
			var releaseCount atomic.Int32
			entry := capture.Listener{Listener: listener, AcquireTCP: func(*net.TCPConn) (capture.TCPFlow, error) {
				return capture.TCPFlow{Target: echo, Release: func() {
					if releaseCount.Add(1) == 1 {
						close(released)
					}
				}}, nil
			}}
			entry.PrepareDialer = func(_ *net.TCPConn, d net.Dialer) (net.Dialer, error) {
				if step == "prepare failure" {
					return d, errors.New("test prepare failure")
				}
				if step == "dial failure" {
					d.Control = func(_, _ string, _ syscall.RawConn) error { return errors.New("test dial failure") }
				}
				return d, nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			var workers sync.WaitGroup
			stopped := make(chan struct{})
			go func() {
				_ = s.serveTCP(ctx, entry, &workers)
				workers.Wait()
				close(stopped)
			}()
			defer func() {
				cancel()
				listener.Close()
				select {
				case <-stopped:
				case <-time.After(time.Second):
					t.Error("TCP workers did not exit")
				}
			}()
			client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if step == "normal exit" || step == "shutdown" {
				_ = client.SetDeadline(time.Now().Add(time.Second))
				want := []byte("held")
				if _, err := client.Write(want); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(want))
				if _, err := io.ReadFull(client, got); err != nil || string(got) != string(want) {
					t.Fatalf("relay read %q: %v", got, err)
				}
				if n := releaseCount.Load(); n != 0 {
					t.Fatalf("TCP flow released %d times while the connection was active", n)
				}
				if step == "shutdown" {
					cancel()
				} else {
					client.Close()
				}
			}
			select {
			case <-released:
			case <-time.After(time.Second):
				t.Fatal("TCP flow was not released")
			}
			listener.Close()
			<-stopped
			if n := releaseCount.Load(); n != 1 {
				t.Fatalf("TCP flow released %d times", n)
			}
		})
	}
}
