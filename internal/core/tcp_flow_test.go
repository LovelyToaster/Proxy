package core

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/routing"
)

func TestTCPFlowLifetimeRelease(t *testing.T) {
	for _, step := range []string{"routing failure", "connection limit", "prepare failure", "dial failure", "normal exit", "shutdown", "IPv4 fallback"} {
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
			if step == "IPv4 fallback" {
				up := startMockDNSUDP(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
					r := new(dns.Msg).SetReply(q)
					rr := "AAAA ::1"
					if q.Question[0].Qtype == dns.TypeA {
						rr = "A 127.0.0.1"
					}
					record, _ := dns.NewRR("release.test. 60 IN " + rr)
					r.Answer = []dns.RR{record}
					_ = w.WriteMsg(r)
				}))
				cfg.DNS = config.DNS{
					Enabled: true, Timeout: time.Second,
					Upstreams: map[string]config.DNSUpstream{"up": {Type: "udp", Address: up.String()}},
					Rules:     []config.DNSRule{{Upstream: "up"}},
				}
				s.dns, err = dnsengine.New(cfg.DNS, net.Dialer{})
				if err != nil {
					t.Fatal(err)
				}
				defer s.dns.Close()
				s.dns.ServeDNS(nopResponseWriter{}, new(dns.Msg).SetQuestion("release.test.", dns.TypeAAAA))
				echo = netip.AddrPortFrom(netip.IPv6Loopback(), echo.Port())
			}
			s.snap.Store(s.buildRouteSnapshot(cfg, routes, 1))
			if step == "connection limit" {
				s.active[1] = connection{}
			}
			initialActive := len(s.active)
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
				if step == "IPv4 fallback" {
					d.Control = func(network, _ string, _ syscall.RawConn) error {
						if network == "tcp6" {
							return errors.New("test IPv6 failure")
						}
						return nil
					}
				}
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
			if step == "normal exit" || step == "shutdown" || step == "IPv4 fallback" {
				_ = client.SetDeadline(time.Now().Add(3 * time.Second))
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
			if len(s.active) != initialActive {
				t.Fatalf("active connections: got %d, want %d", len(s.active), initialActive)
			}
			if step == "IPv4 fallback" && (s.ipv6Fallbacks.Load() != 1 || s.tcpIPv4.Load() != 1) {
				t.Fatal("expected one IPv4 fallback connection")
			}
			if n := releaseCount.Load(); n != 1 {
				t.Fatalf("TCP flow released %d times", n)
			}
		})
	}
}
