package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxy.local/m0/internal/ipc"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
)

func TestStatsPersistenceAcrossRestartAndReload(t *testing.T) {
	dir := t.TempDir()
	runtimeDir := filepath.Join(dir, "runtime")
	configPath := filepath.Join(dir, "proxy.yaml")
	statsFile := filepath.Join(dir, "data", "stats.dat")

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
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

	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	listenPort := tmpLn.Addr().(*net.TCPAddr).Port
	tmpLn.Close()
	writeCfg := func(persistFile string, retention int) {
		body := fmt.Sprintf(`version: 1
listeners:
  - address: 127.0.0.1:%d
    target: %s
    network: tcp
outbounds:
  direct:
    type: direct
routing:
  rules:
    - outbound: direct
stats:
  enabled: true
  persist:
    enabled: true
    file: %s
    retention_days: %d
    sync_interval: 0s
`, listenPort, echoLn.Addr().String(), filepath.ToSlash(persistFile), retention)
		if err := os.WriteFile(configPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	writeCfg("data/stats.dat", 7)

	runOnce := func(fn func()) {
		ctx, cancel := context.WithCancel(context.Background())
		ready := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- ServeReady(ctx, configPath, runtimeDir, func() { close(ready) })
		}()
		select {
		case <-ready:
		case err := <-done:
			t.Fatalf("ServeReady exited early: %v", err)
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatalf("ServeReady timed out")
		}
		fn()
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("ServeReady returned error: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("ServeReady shutdown timed out")
		}
	}

	sendEcho := func() {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 3*time.Second)
		if err != nil {
			t.Fatalf("dial proxy listener: %v", err)
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("ping"))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("read echo: %v", err)
		}
	}

	callStats := func(rangeKey string) stats.Report {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		raw, err := ipc.Call(ctx, runtimeDir, "stats:"+rangeKey)
		if err != nil {
			t.Fatalf("ipc stats:%s failed: %v", rangeKey, err)
		}
		var rep stats.Report
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("unmarshal stats: %v", err)
		}
		return rep
	}

	// First run: 2 TCP connections, test hot-reload retention_days & reject file change.
	runOnce(func() {
		sendEcho()
		sendEcho()
		rep := callStats(stats.RangeSession)
		if rep.Summary.TCP.Connections != 2 || rep.Summary.IPv4 != 2 {
			t.Fatalf("first run session stats: tcp=%d ipv4=%d", rep.Summary.TCP.Connections, rep.Summary.IPv4)
		}

		// Hot-reload retention_days succeeds and preserves counts.
		writeCfg("data/stats.dat", 10)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := ipc.Call(ctx, runtimeDir, "reload")
		cancel()
		if err != nil {
			t.Fatalf("reload retention_days failed: %v", err)
		}
		rep = callStats(stats.Range24H)
		if rep.RetentionDays != 10 || rep.Summary.TCP.Connections != 2 {
			t.Fatalf("after reload: retention=%d tcp=%d", rep.RetentionDays, rep.Summary.TCP.Connections)
		}

		// Changing stats.persist.file must require restart.
		writeCfg("data/other.dat", 10)
		ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
		_, err = ipc.Call(ctx, runtimeDir, "reload")
		cancel()
		if err == nil || !strings.Contains(err.Error(), "stats.persist.file") {
			t.Fatalf("expected stats.persist.file restart error, got %v", err)
		}
		writeCfg("data/stats.dat", 7)
	})

	if _, err := os.Stat(statsFile); err != nil {
		t.Fatalf("expected persisted stats file %s after shutdown: %v", statsFile, err)
	}

	// Second run: 1 new TCP connection; 24h should show 3, session should show 1.
	runOnce(func() {
		sendEcho()
		rep24h := callStats(stats.Range24H)
		if rep24h.Summary.TCP.Connections != 3 {
			t.Fatalf("after restart 24h tcp=%d want 3", rep24h.Summary.TCP.Connections)
		}
		repSession := callStats(stats.RangeSession)
		if repSession.Summary.TCP.Connections != 1 {
			t.Fatalf("after restart session tcp=%d want 1", repSession.Summary.TCP.Connections)
		}
	})
}

func TestOverviewReadsFromPersistedStats(t *testing.T) {
	dir := t.TempDir()
	statsFile := filepath.Join(dir, "data", "stats.dat")
	now := time.Now()

	seed := stats.NewStore(stats.Options{
		StartedAt:      now.Add(-time.Hour),
		RetentionDays:  7,
		PersistEnabled: true,
		PersistFile:    statsFile,
	})
	seed.Collect(now.Add(-10*time.Minute), stats.Snapshot{
		TCPConnected: map[string]uint64{"proxy": 12},
		UDPOpened:    map[string]uint64{"direct": 30, "proxy": 3},
		TCPErrors:    stats.TCPErrors{DialFailed: 2},
		UDPDrops:     stats.UDPDrops{Budget: 4},
		DNSEnabled:   true,
		DNS: stats.DNSCounters{
			Queries:   20,
			CacheHits: 15,
			Upstreams: map[string]stats.DNSUpstreamCounters{
				"mainland": {Requests: 5},
			},
		},
	})
	if err := seed.Save(now.Add(-10 * time.Minute)); err != nil {
		t.Fatalf("seed save failed: %v", err)
	}

	reloaded := stats.NewStore(stats.Options{
		StartedAt:      now,
		RetentionDays:  7,
		PersistEnabled: true,
		PersistFile:    statsFile,
	})
	if err := reloaded.Load(now); err != nil {
		t.Fatalf("reload stats failed: %v", err)
	}

	s := &state{
		startedAt:  now,
		active:     make(map[uint64]connection),
		connected:  make(map[string]uint64),
		udp:        session.NewUDP(nil),
		statsStore: reloaded,
	}
	defer s.udp.Close()

	ov, err := s.Overview()
	if err != nil {
		t.Fatalf("Overview failed: %v", err)
	}
	// Outbound distribution combines TCP + UDP from persisted 24h stats.
	if ov.Connected["direct"] != 30 || ov.Connected["proxy"] != 15 {
		t.Fatalf("unexpected overview connected: %+v", ov.Connected)
	}
	if ov.TCPErrors.DialFailed != 2 || ov.UDPStats.Dropped != 4 {
		t.Fatalf("unexpected overview errors/drops: tcp=%+v udp=%d", ov.TCPErrors, ov.UDPStats.Dropped)
	}
	if !ov.DNSStats.Enabled || ov.DNSStats.Queries != 20 || ov.DNSStats.CacheHits != 15 || ov.DNSStats.UpstreamRequests["mainland"] != 5 {
		t.Fatalf("unexpected overview DNSStats: %+v", ov.DNSStats)
	}
}
