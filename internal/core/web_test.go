package core

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
)

func TestStateWebProvider(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	base := "outbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\n"
	if err := os.WriteFile(path, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := routing.Open(cfg.Routing)
	if err != nil {
		t.Fatal(err)
	}
	defer routes.Close()

	s := &state{
		cfg:        cfg,
		routes:     routes,
		generation: 1,
		active:     make(map[uint64]connection),
		connected:  map[string]uint64{"direct": 10},
		store:      geodata.ForConfig(path),
		geoTimer:   make(chan struct{}, 1),
		udp:        session.NewUDP(nil),
		configPath: path,
	}
	defer s.udp.Close()

	overview, err := s.Overview()
	if err != nil {
		t.Fatalf("Overview failed: %v", err)
	}
	if overview.Generation != 1 || overview.Connected["direct"] != 10 || overview.ActiveTCP != 0 {
		t.Fatalf("unexpected overview: %+v", overview)
	}

	targetAddr := netip.MustParseAddrPort("150.171.27.11:443")
	s.active[1] = connection{
		ID:          1,
		Source:      "127.0.0.1:58473",
		Destination: targetAddr,
		Outbound:    "direct",
		Started:     time.Now().Add(-65 * time.Second),
	}

	overview, err = s.Overview()
	if err != nil {
		t.Fatalf("Overview failed: %v", err)
	}
	if overview.ActiveTCP != 1 || len(overview.ActiveConns) != 1 {
		t.Fatalf("expected 1 active conn, got %+v", overview)
	}
	conn0 := overview.ActiveConns[0]
	if conn0.Source != "127.0.0.1:58473" || conn0.Destination != "150.171.27.11:443" {
		t.Fatalf("unexpected conn info: %+v", conn0)
	}
	if conn0.Duration != "1分5秒" {
		t.Fatalf("unexpected duration format: %s", conn0.Duration)
	}

	snapshot := s.Logs(0)
	if snapshot.Next == 0 && len(snapshot.Entries) > 0 {
		t.Fatalf("unexpected log snapshot: %+v", snapshot)
	}

	// FlushDNS when nil should return error
	if err := s.FlushDNS(); err == nil {
		t.Fatal("expected error when DNS is nil")
	}

	// Verify drop callbacks run without holding s.mu and concurrent Overview calls remain safe.
	s.kernelUDPDrops = func() (uint64, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return 7, nil
	}
	s.captureUDPDrops = func() (uint64, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return 3, nil
	}

	overview, err = s.Overview()
	if err != nil {
		t.Fatalf("Overview with drop callbacks failed: %v", err)
	}
	if overview.UDPStats.KernelDropped == nil || *overview.UDPStats.KernelDropped != 7 {
		t.Fatalf("unexpected kernel drops: %+v", overview.UDPStats.KernelDropped)
	}
	if overview.UDPStats.CaptureDropped == nil || *overview.UDPStats.CaptureDropped != 3 {
		t.Fatalf("unexpected capture drops: %+v", overview.UDPStats.CaptureDropped)
	}

	// Reload should succeed and apply configured log level
	_, _ = logging.SetConfiguredLevel(cfg.Log)
	t.Cleanup(func() { _, _ = logging.SetConfiguredLevel("info") })

	status, err := s.SetLogLevel("debug")
	if err != nil || status.Current != "debug" || !status.Temporary {
		t.Fatalf("unexpected temporary log status: %+v %v", status, err)
	}

	if err := os.WriteFile(path, []byte("log: warn\n"+base), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	if s.generation != 2 {
		t.Fatalf("expected generation 2, got %d", s.generation)
	}
	if got := s.LogLevel(); got.Configured != "warn" || got.Current != "warn" || got.Temporary {
		t.Fatalf("expected reload to reset temporary log level to warn, got %+v", got)
	}
}

func TestStateWebProviderDNSLatency(t *testing.T) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()

	srv := &dns.Server{
		PacketConn: udpConn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(12 * time.Millisecond)
			m := new(dns.Msg).SetReply(r)
			if len(r.Question) > 0 {
				rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 1.2.3.4")
				m.Answer = []dns.RR{rr}
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	probeLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := netip.MustParseAddrPort(probeLn.LocalAddr().String())
	probeLn.Close()

	dnsCfg := config.DNS{
		Enabled: true,
		Listen:  []netip.AddrPort{listenAddr},
		Timeout: 2 * time.Second,
		Cache:   config.DNSCache{Enabled: true, MaxEntries: 64},
		Upstreams: map[string]config.DNSUpstream{
			"default": {Type: "udp", Address: udpConn.LocalAddr().String()},
		},
		Rules: []config.DNSRule{{Upstream: "default"}},
	}
	eng, err := dnsengine.New(dnsCfg, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	servers, err := eng.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer servers.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := dnsengine.Probe(ctx, listenAddr, "udp", "overview.latency.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	// Second query hits fresh cache
	if _, err := dnsengine.Probe(ctx, listenAddr, "udp", "overview.latency.test", dns.TypeA); err != nil {
		t.Fatal(err)
	}

	s := &state{
		cfg:       config.Config{DNS: dnsCfg},
		active:    make(map[uint64]connection),
		connected: make(map[string]uint64),
		udp:       session.NewUDP(nil),
		dns:       eng,
	}
	defer s.udp.Close()

	overview, err := s.Overview()
	if err != nil {
		t.Fatalf("Overview failed: %v", err)
	}
	if !overview.DNSStats.Enabled || overview.DNSStats.Queries != 2 || overview.DNSStats.FreshHits != 1 {
		t.Fatalf("unexpected DNSStats: %+v", overview.DNSStats)
	}
	if overview.DNSStats.Latency.UpstreamMs < 10 || overview.DNSStats.Latency.OverallMs <= 0 {
		t.Fatalf("expected mapped DNS latency in Overview, got %+v", overview.DNSStats.Latency)
	}
}
