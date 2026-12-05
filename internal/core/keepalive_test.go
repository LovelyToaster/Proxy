package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/routing"
)

func TestExplicitListenerKeepAliveAndReload(t *testing.T) {
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	echoAddr := echoLn.Addr().String()

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	probeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := probeLn.Addr().String()
	probeLn.Close()

	configPath := filepath.Join(t.TempDir(), "proxy.yaml")
	baseYAML := fmt.Sprintf(`version: 1
listeners:
  - address: %s
    target: %s
    network: tcp
outbounds:
  direct:
    type: direct
routing:
  rules:
    - outbound: direct
`, listenAddr, echoAddr)
	if err := os.WriteFile(configPath, []byte(baseYAML), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := routing.Open(cfg.Routing)
	if err != nil {
		t.Fatal(err)
	}
	s := &state{
		configPath: configPath,
		cfg:        cfg,
		routes:     routes,
		generation: 1,
		active:     make(map[uint64]connection),
		connected:  make(map[string]uint64),
		store:      geodata.ForConfig(configPath),
		geoTimer:   make(chan struct{}, 1),
	}
	s.snap.Store(&routeSnapshot{cfg: cfg, routes: routes, generation: 1})
	defer func() { s.routes.Close() }()

	listeners, err := openListeners(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 1 {
		closeListeners(listeners)
		t.Fatalf("expected 1 explicit listener, got %d", len(listeners))
	}
	if !listeners[0].KeepAlive.Equal(config.TCPKeepAlive{}) {
		closeListeners(listeners)
		t.Fatalf("expected default Linux TCPKeepAlive on listener, got %+v", listeners[0].KeepAlive)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var acceptors, connections sync.WaitGroup
	acceptors.Go(func() {
		_ = s.serveTCP(ctx, listeners[0], &connections)
	})
	t.Cleanup(func() {
		cancel()
		closeListeners(listeners)
		acceptors.Wait()
		connections.Wait()
	})

	assertEcho := func(payload string) {
		t.Helper()
		c, err := net.DialTimeout("tcp4", listenAddr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != payload {
			t.Fatalf("echo got %q, want %q", got, payload)
		}
	}

	assertEcho("ping-default")

	updatedYAML := baseYAML + `network:
  idle_timeout: 0s
  tcp_keepalive:
    idle: 15m
    interval: 45s
    count: 6
`
	if err := os.WriteFile(configPath, []byte(updatedYAML), 0600); err != nil {
		t.Fatal(err)
	}
	gen, err := s.reload(configPath)
	if err != nil || gen != 2 {
		t.Fatalf("reload failed: gen=%d err=%v", gen, err)
	}
	snap := s.snapshot()
	if snap.cfg.Network.IdleTimeout != 0 ||
		snap.cfg.Network.TCPKeepAlive.EffectiveIdle() != 15*time.Minute ||
		snap.cfg.Network.TCPKeepAlive.EffectiveInterval() != 45*time.Second ||
		snap.cfg.Network.TCPKeepAlive.EffectiveCount() != 6 {
		t.Fatalf("unexpected reloaded network config: %+v", snap.cfg.Network)
	}
	assertEcho("ping-reloaded-custom")

	disabledYAML := baseYAML + `network:
  idle_timeout: 0s
  tcp_keepalive:
    enabled: false
`
	if err := os.WriteFile(configPath, []byte(disabledYAML), 0600); err != nil {
		t.Fatal(err)
	}
	gen, err = s.reload(configPath)
	if err != nil || gen != 3 {
		t.Fatalf("reload(disabled) failed: gen=%d err=%v", gen, err)
	}
	if s.snapshot().cfg.Network.TCPKeepAlive.IsEnabled() {
		t.Fatal("expected tcp_keepalive disabled after reload")
	}
	assertEcho("ping-reloaded-disabled")
}
