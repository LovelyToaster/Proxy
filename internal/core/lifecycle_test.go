package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/ipc"
)

func TestStartupRollbackBoundaries(t *testing.T) {
	for _, stage := range []string{"ipc", "tcp", "udp", "cancel", "guard"} {
		t.Run(stage, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "runtime")
			path := filepath.Join(t.TempDir(), "proxy.yaml")
			// 保留不同端口直到配置写完，避免测试端口互相碰撞。
			var sockets []net.Listener
			var addresses []string
			for range 4 {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { l.Close() })
				sockets = append(sockets, l)
				addresses = append(addresses, l.Addr().String())
			}
			cfg := fmt.Sprintf(`capture: {mode: off}
listeners:
  - {network: tcp, address: '%[1]s', target: '127.0.0.1:12345'}
  - {network: tcp, address: '%[2]s', target: '127.0.0.1:12345'}
  - {network: udp, address: '%[3]s', target: '127.0.0.1:12345'}
  - {network: udp, address: '%[4]s', target: '127.0.0.1:12345'}
outbounds:
  direct: {type: direct}
routing:
  rules: [{outbound: direct}]
`, addresses[0], addresses[1], addresses[2], addresses[3])
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			for i, l := range sockets {
				if stage != "tcp" || i != 1 {
					l.Close()
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var held interface{ Close() error }
			var err error
			switch stage {
			case "ipc":
				held, err = ipc.Listen(dir, "")
			case "tcp":
				held = sockets[1]
			case "udp":
				held, err = net.ListenPacket("udp4", addresses[3])
			case "cancel":
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			injected := errors.New("guard failed")
			start := func(config.Capture, string, *net.Resolver, ...map[string]config.Outbound) (*capture.Guard, error) {
				return nil, injected
			}
			err = serveManaged(ctx, path, dir, func() { t.Error("unexpected ready"); cancel() }, nil, start)
			if held != nil {
				held.Close()
			}
			if err == nil || errors.Is(err, injected) != (stage == "guard") || errors.Is(err, context.Canceled) != (stage == "cancel") {
				t.Fatalf("unexpected startup result: %v", err)
			}
			if stage == "tcp" && !strings.Contains(err.Error(), addresses[1]) || stage == "udp" && !strings.Contains(err.Error(), addresses[3]) {
				t.Fatalf("wrong listener failed: %v", err)
			}
			// 同一配置、控制目录和端口应能立即重新启动。
			retry, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			ready := 0
			err = ServeReady(retry, path, dir, func() { ready++; stop() })
			if err != nil || ready != 1 {
				t.Fatalf("restart ready=%d err=%v", ready, err)
			}
		})
	}
}

func TestLifecycleWebBindRollback(t *testing.T) {
	held, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	dir := filepath.Join(t.TempDir(), "run")
	cfg := fmt.Sprintf("web: {enabled: true, listen: '%s'}\nlisteners:\n  - {network: tcp, address: '%s', target: '127.0.0.1:12345'}\noutbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\n", held.Addr(), addr)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	err = ServeReady(ctx, path, dir, func() { t.Error("unexpected ready"); cancel() })
	if err == nil || !strings.Contains(err.Error(), "web dashboard") {
		t.Fatalf("unexpected startup result: %v", err)
	}
	rebound, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	rebound.Close()
	ctl, err := ipc.Listen(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	ctl.Close()
}

// DNS 最后绑定 UDP，此处强制它失败，检查已打开的 TCP、Web 和控制通道。
func TestLifecycleDNSBindRollback(t *testing.T) {
	occupied, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	dnsAddr := occupied.LocalAddr().String()
	dnsTCP, err := net.Listen("tcp4", dnsAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer dnsTCP.Close()
	web, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	webAddr := web.Addr().String()
	web.Close()
	dnsTCP.Close()
	dir := filepath.Join(t.TempDir(), "run")
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	cfg := fmt.Sprintf(`web: {enabled: true, listen: '%s'}
outbounds:
  direct: {type: direct}
routing:
  rules: [{outbound: direct}]
dns:
  enabled: true
  listen: ['%s']
  upstreams:
    lab: {type: udp, address: '127.0.0.1:5353'}
  rules: [{upstream: lab}]
`, webAddr, dnsAddr)
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err = ServeReady(ctx, path, dir, func() { t.Error("unexpected ready"); cancel() })
	if err == nil || !strings.Contains(err.Error(), "listen udp") || !strings.Contains(err.Error(), dnsAddr) {
		t.Fatalf("expected DNS UDP bind failure, got %v", err)
	}
	for _, addr := range []string{webAddr, dnsAddr} {
		l, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	ctl, err := ipc.Listen(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	ctl.Close()
}
