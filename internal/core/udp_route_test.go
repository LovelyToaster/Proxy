package core

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
)

func makeTestGeoIPDAT(t testing.TB, code string, prefixes ...string) string {
	t.Helper()
	bytesField := func(data []byte, n protowire.Number, value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(data, n, protowire.BytesType), value)
	}
	entry := bytesField(nil, 1, []byte(code))
	for _, text := range prefixes {
		p := netip.MustParsePrefix(text)
		cidr := bytesField(nil, 1, p.Addr().AsSlice())
		cidr = protowire.AppendVarint(protowire.AppendTag(cidr, 2, protowire.VarintType), uint64(p.Bits()))
		entry = bytesField(entry, 2, cidr)
	}
	raw := bytesField(nil, 1, entry)
	path := filepath.Join(t.TempDir(), "geoip.dat")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func makeUDPTestState(t testing.TB, cfg config.Config, gen uint64, dns *dnsengine.Engine) *state {
	t.Helper()
	table, err := routing.Open(cfg.Routing)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { table.Close() })
	st := &state{
		cfg:        cfg,
		routes:     table,
		dns:        dns,
		generation: gen,
	}
	st.snap.Store(st.buildRouteSnapshot(cfg, table, gen))
	return st
}

func assertRouteEqual(t *testing.T, got *session.Route, want session.Route) {
	t.Helper()
	if got == nil {
		t.Fatalf("got nil route, want %+v", want)
	}
	if got.Selected != want.Selected ||
		got.Name != want.Name ||
		got.Generation != want.Generation ||
		got.Outbound != want.Outbound ||
		got.Network != want.Network ||
		got.Dialer.Resolver != want.Dialer.Resolver {
		t.Fatalf("route mismatch:\ngot  %+v\nwant %+v", *got, want)
	}
}

func TestUDPRouteTemplatesHTTPFallbackAndDNSBinding(t *testing.T) {
	dnsCfg1 := config.DNS{
		Enabled: true,
		Timeout: time.Second,
		Upstreams: map[string]config.DNSUpstream{
			"u1": {Type: "udp", Address: "127.0.0.1:53531"},
		},
		Rules: []config.DNSRule{{Upstream: "u1"}},
	}
	dns1, err := dnsengine.New(dnsCfg1, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer dns1.Close()

	cfg := config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct":   {Type: "direct"},
			"socks":    {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
			"http_fb":  {Type: "http", Address: "127.0.0.1:8080", UDPFallback: "socks"},
			"http_raw": {Type: "http", Address: "127.0.0.1:8080"},
		},
		Routing: config.Routing{
			Rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("198.18.1.0/24"), Outbound: "http_fb"},
				{Network: "udp", CIDR: netip.MustParsePrefix("198.18.2.0/24"), Outbound: "http_raw"},
				{Network: "udp", Outbound: "direct"},
			},
		},
		Network: config.Network{MaxUDPSessions: 32, ConnectTimeout: time.Second, UDPTimeout: 2 * time.Second},
	}

	st := makeUDPTestState(t, cfg, 1, dns1)
	lookup := st.newUDPLookup()

	// HTTP outbound with udp_fallback resolves once in template, preserving Selected vs Name.
	tFB := netip.MustParseAddrPort("198.18.1.5:443")
	rFB, err := lookup.Resolve(tFB)
	if err != nil {
		t.Fatal(err)
	}
	if rFB.Selected != "http_fb" || rFB.Name != "socks" || rFB.Outbound.Type != "socks5" || rFB.Generation != 1 {
		t.Fatalf("unexpected http fallback route: %+v", *rFB)
	}
	if rFB.Dialer.Resolver == nil {
		t.Fatal("expected DNS resolver bound on generation 1 template")
	}
	wantFB, err := st.resolveUDP(tFB)
	if err != nil {
		t.Fatal(err)
	}
	assertRouteEqual(t, rFB, wantFB)

	// HTTP outbound without udp_fallback keeps its own config (will fail on DialUDP as before).
	tRaw := netip.MustParseAddrPort("198.18.2.5:443")
	rRaw, err := lookup.Resolve(tRaw)
	if err != nil {
		t.Fatal(err)
	}
	if rRaw.Selected != "http_raw" || rRaw.Name != "http_raw" || rRaw.Outbound.Type != "http" {
		t.Fatalf("unexpected raw http route: %+v", *rRaw)
	}

	// Publish generation 2 with a new prepared DNS engine and changed route:
	// Resolver and Generation must update atomically together.
	dnsCfg2 := config.DNS{
		Enabled: true,
		Timeout: time.Second,
		Upstreams: map[string]config.DNSUpstream{
			"u2": {Type: "udp", Address: "127.0.0.1:53532"},
		},
		Rules: []config.DNSRule{{Upstream: "u2"}},
	}
	dns2, err := dnsengine.Prepare(dnsCfg2, net.Dialer{}, cfg.Outbounds)
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := cfg
	cfg2.Routing = config.Routing{
		Rules: []config.Rule{
			{Network: "udp", CIDR: netip.MustParsePrefix("198.18.1.0/24"), Outbound: "direct"},
			{Network: "udp", Outbound: "socks"},
		},
	}
	routes2, err := routing.Open(cfg2.Routing)
	if err != nil {
		dns2.Close()
		t.Fatal(err)
	}
	gen := st.publish(cfg2, routes2, dns2, geodata.Manifest{})
	if gen != 2 {
		t.Fatalf("generation=%d, want 2", gen)
	}
	rGen2, err := lookup.Resolve(tFB)
	if err != nil {
		t.Fatal(err)
	}
	if rGen2.Generation != 2 || rGen2.Name != "direct" || rGen2.Dialer.Resolver == nil || rGen2.Dialer.Resolver == rFB.Dialer.Resolver {
		t.Fatalf("generation 2 route did not rebind DNS/route cleanly: %+v", *rGen2)
	}
}

func TestUDPRouteL2ThresholdAndGeoIP(t *testing.T) {
	// 7 rules: L1 only (l2 stays nil).
	st7 := makeBenchUDPState(t, 7, false)
	if st7.loadSnapshot().useUDPL2 {
		t.Fatal("7 rules should not enable L2")
	}
	l7 := st7.newUDPLookupWithMode(udpCacheAuto)
	if _, err := l7.Resolve(netip.MustParseAddrPort("198.18.0.1:443")); err != nil {
		t.Fatal(err)
	}
	if l7.l2 != nil {
		t.Fatal("7 rules unexpectedly allocated L2 table")
	}

	// 8 rules: L2 enabled lazily on first miss.
	st8 := makeBenchUDPState(t, 8, false)
	if !st8.loadSnapshot().useUDPL2 {
		t.Fatal("8 rules should enable L2")
	}
	l8 := st8.newUDPLookupWithMode(udpCacheAuto)
	if l8.l2 != nil {
		t.Fatal("L2 should be lazily allocated, not eager")
	}
	if _, err := l8.Resolve(netip.MustParseAddrPort("198.18.0.1:443")); err != nil {
		t.Fatal(err)
	}
	if l8.l2 == nil {
		t.Fatal("8 rules did not allocate L2 after lookup")
	}

	// Reloading from 8 rules down to 4 rules must release L2.
	cfg4 := st8.cfg
	cfg4.Routing.Rules = cfg4.Routing.Rules[len(cfg4.Routing.Rules)-4:]
	routes4, err := routing.Open(cfg4.Routing)
	if err != nil {
		t.Fatal(err)
	}
	st8.publish(cfg4, routes4, nil, geodata.Manifest{})
	if _, err := l8.Resolve(netip.MustParseAddrPort("198.18.0.1:443")); err != nil {
		t.Fatal(err)
	}
	if l8.l2 != nil {
		t.Fatal("L2 was not released after reload dropped below threshold")
	}

	// Built-in "private" GeoIP rule alone must NOT enable L2 when rule count < 8.
	privCfg := config.Config{
		Capture:   config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{"direct": {Type: "direct"}},
		Routing: config.Routing{
			Rules: []config.Rule{
				{Network: "udp", GeoIP: "private", Outbound: "direct"},
				{Network: "udp", Outbound: "direct"},
			},
		},
	}
	stPriv := makeUDPTestState(t, privCfg, 1, nil)
	if stPriv.loadSnapshot().useUDPL2 {
		t.Fatal("geoip: private alone should not enable L2")
	}

	// Real GeoIP DB rule with only 2 rules MUST enable L2.
	geoPath := makeTestGeoIPDAT(t, "CN", "198.18.0.0/16")
	geoCfg := config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct": {Type: "direct"},
			"proxy":  {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		},
		Routing: config.Routing{
			GeoIPDB: geoPath,
			Rules: []config.Rule{
				{Network: "udp", GeoIP: "CN", Outbound: "direct"},
				{Network: "udp", Outbound: "proxy"},
			},
		},
	}
	stGeo := makeUDPTestState(t, geoCfg, 1, nil)
	if !stGeo.loadSnapshot().useUDPL2 {
		t.Fatal("real GeoIP DB rule should enable L2")
	}
	lGeo := stGeo.newUDPLookupWithMode(udpCacheAuto)
	rCN, err := lGeo.Resolve(netip.MustParseAddrPort("198.18.1.1:443"))
	if err != nil || rCN.Name != "direct" {
		t.Fatalf("GeoIP CN match failed: %+v err=%v", rCN, err)
	}
	rOther, err := lGeo.Resolve(netip.MustParseAddrPort("198.51.100.1:443"))
	if err != nil || rOther.Name != "proxy" {
		t.Fatalf("GeoIP fallback failed: %+v err=%v", rOther, err)
	}
}

func TestUDPRouteCacheKeysCollisionsAnd105SnapshotSwitches(t *testing.T) {
	// Build >= 8 rules so L2 is active, covering:
	// - same port different IP
	// - same IP different port
	// - no-route targets (never cached)
	// - IPv4-mapped IPv6 addresses
	// - IPv6 addresses with and without zones
	rules := []config.Rule{
		{Network: "udp", CIDR: netip.MustParsePrefix("198.18.1.0/24"), PortFirst: 443, PortLast: 443, Outbound: "out_a"},
		{Network: "udp", CIDR: netip.MustParsePrefix("198.18.1.0/24"), PortFirst: 8443, PortLast: 8443, Outbound: "out_b"},
		{Network: "udp", CIDR: netip.MustParsePrefix("198.18.2.0/24"), PortFirst: 443, PortLast: 443, Outbound: "out_b"},
		{Network: "udp", CIDR: netip.MustParsePrefix("198.18.3.0/24"), Outbound: "http_fb"},
		{Network: "udp", CIDR: netip.MustParsePrefix("2001:db8:1::/48"), Outbound: "out_a"},
		{Network: "udp", CIDR: netip.MustParsePrefix("2001:db8:2::/48"), Outbound: "out_b"},
		{Network: "udp", CIDR: netip.MustParsePrefix("fe80::/10"), Outbound: "out_a"},
		{Network: "udp", CIDR: netip.MustParsePrefix("198.18.4.0/24"), Outbound: "out_a"},
	}
	cfg := config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"out_a":   {Type: "direct"},
			"out_b":   {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
			"http_fb": {Type: "http", Address: "127.0.0.1:8080", UDPFallback: "out_b"},
		},
		Routing: config.Routing{Rules: rules},
		Network: config.Network{MaxUDPSessions: 64, ConnectTimeout: time.Second, UDPTimeout: 2 * time.Second},
	}
	st := makeUDPTestState(t, cfg, 1, nil)
	lookup := st.newUDPLookupWithMode(udpCacheAuto)

	targets := []netip.AddrPort{
		netip.MustParseAddrPort("198.18.1.10:443"),          // out_a
		netip.MustParseAddrPort("198.18.1.10:8443"),         // out_b (same IP, diff port)
		netip.MustParseAddrPort("198.18.2.10:443"),          // out_b (same port, diff IP)
		netip.MustParseAddrPort("[::ffff:198.18.1.10]:443"), // IPv4-mapped -> out_a
		netip.MustParseAddrPort("198.18.3.9:5353"),          // http_fb -> out_b
		netip.MustParseAddrPort("[2001:db8:1::5]:443"),      // IPv6 out_a
		netip.MustParseAddrPort("[2001:db8:2::5]:443"),      // IPv6 out_b
		netip.MustParseAddrPort("[fe80::1%eth0]:443"),       // IPv6 with zone
		netip.MustParseAddrPort("[fe80::1%eth1]:443"),       // IPv6 with different zone
		netip.MustParseAddrPort("203.0.113.99:9999"),        // no route!
	}

	// Verify exact match with legacy resolveUDP on cold & warm passes.
	for pass := range 3 {
		for _, target := range targets {
			want, wantErr := st.resolveUDP(target)
			got, gotErr := lookup.Resolve(target)
			if (gotErr != nil) != (wantErr != nil) {
				t.Fatalf("pass=%d target=%s err mismatch: got=%v want=%v", pass, target, gotErr, wantErr)
			}
			if wantErr == nil {
				assertRouteEqual(t, got, want)
			}
		}
	}

	// Force hash collisions: find 4 distinct targets that hash to the exact same L2 set index!
	var colliding []netip.AddrPort
	var bucket uint64
	for i := 1; i < 65535 && len(colliding) < 4; i++ {
		var cand netip.AddrPort
		if len(colliding)%2 == 0 {
			cand = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 1, byte(i & 0xff)}), 443)
		} else {
			cand = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 2, byte(i & 0xff)}), 443)
		}
		if i > 255 {
			if len(colliding)%2 == 0 {
				cand = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 4, byte(i & 0xff)}), uint16(1000+(i>>8)))
			} else {
				cand = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 3, byte(i & 0xff)}), uint16(1000+(i>>8)))
			}
		}
		idx := hashUDPTarget(lookup.seed, cand) & (udpRouteL2Sets - 1)
		if len(colliding) == 0 {
			bucket = idx
			colliding = append(colliding, cand)
		} else if idx == bucket {
			dup := false
			for _, prev := range colliding {
				if prev == cand {
					dup = true
					break
				}
			}
			if !dup {
				colliding = append(colliding, cand)
			}
		}
	}
	if len(colliding) < 4 {
		t.Fatalf("could not generate 4 colliding keys, got %d", len(colliding))
	}
	for round := range 5 {
		for _, cand := range colliding {
			want, err := st.resolveUDP(cand)
			if err != nil {
				t.Fatal(err)
			}
			got, err := lookup.Resolve(cand)
			if err != nil {
				t.Fatalf("collision round=%d target=%s err=%v", round, cand, err)
			}
			assertRouteEqual(t, got, want)
		}
	}

	// Verify >= 100 snapshot switches (105 switches) match resolveUDP on every single packet.
	for sw := range 105 {
		nextCfg := cfg
		nextRules := make([]config.Rule, len(rules))
		copy(nextRules, rules)
		if sw%2 == 0 {
			nextRules[0].Outbound = "out_b"
			nextRules[2].Outbound = "out_a"
		} else {
			nextRules[0].Outbound = "out_a"
			nextRules[2].Outbound = "http_fb"
		}
		nextCfg.Routing = config.Routing{Rules: nextRules}
		nextTable, err := routing.Open(nextCfg.Routing)
		if err != nil {
			t.Fatal(err)
		}
		gen := st.publish(nextCfg, nextTable, nil, geodata.Manifest{})
		if gen != uint64(sw+2) {
			t.Fatalf("switch %d gen=%d", sw, gen)
		}
		for _, target := range targets {
			want, wantErr := st.resolveUDP(target)
			got, gotErr := lookup.Resolve(target)
			if (gotErr != nil) != (wantErr != nil) {
				t.Fatalf("switch=%d target=%s err mismatch: got=%v want=%v", sw, target, gotErr, wantErr)
			}
			if wantErr == nil {
				assertRouteEqual(t, got, want)
			}
		}
	}
}

func TestUDPRouteZeroAllocsAfterWarmup(t *testing.T) {
	st := makeBenchUDPState(t, 16, false)
	lookup := st.newUDPLookup()
	t1 := netip.MustParseAddrPort("198.18.0.1:10001")
	t2 := netip.MustParseAddrPort("198.18.0.2:10002")
	if _, err := lookup.Resolve(t1); err != nil {
		t.Fatal(err)
	}
	if _, err := lookup.Resolve(t2); err != nil {
		t.Fatal(err)
	}
	allocsL1 := testing.AllocsPerRun(1000, func() {
		_, _ = lookup.Resolve(t2)
	})
	if allocsL1 != 0 {
		t.Fatalf("L1 hit allocs = %.2f, want 0", allocsL1)
	}
	flip := false
	allocsL2 := testing.AllocsPerRun(1000, func() {
		flip = !flip
		if flip {
			_, _ = lookup.Resolve(t1)
		} else {
			_, _ = lookup.Resolve(t2)
		}
	})
	if allocsL2 != 0 {
		t.Fatalf("L2 hit allocs = %.2f, want 0", allocsL2)
	}
}

func TestUDPRouteConcurrentTwoListenersAndHotReload(t *testing.T) {
	// Two real UDP echo backends and two concurrent UDP.Serve listeners sharing one state.
	echo := func() (*net.UDPConn, netip.AddrPort) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				_, _ = c.WriteToUDPAddrPort(buf[:n], addr)
			}
		}()
		t.Cleanup(func() { c.Close() })
		return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	_, target1 := echo()
	_, target2 := echo()

	cfg := config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct_a": {Type: "direct"},
			"direct_b": {Type: "direct"},
		},
		Routing: config.Routing{
			Rules: []config.Rule{
				{Network: "udp", PortFirst: target1.Port(), PortLast: target1.Port(), Outbound: "direct_a"},
				{Network: "udp", PortFirst: target2.Port(), PortLast: target2.Port(), Outbound: "direct_b"},
			},
		},
		Network: config.Network{
			MaxUDPSessions: 64,
			ConnectTimeout: time.Second,
			UDPTimeout:     250 * time.Millisecond,
		},
	}
	st := makeUDPTestState(t, cfg, 1, nil)
	mgr := session.NewUDPWithLookup(st.newUDPLookup)
	defer mgr.Close()

	l1, err := capture.ListenExplicitUDP(netip.MustParseAddrPort("127.0.0.1:0"), target1)
	if err != nil {
		t.Fatal(err)
	}
	l2, err := capture.ListenExplicitUDP(netip.MustParseAddrPort("127.0.0.1:0"), target2)
	if err != nil {
		l1.Close()
		t.Fatal(err)
	}

	var serveWG sync.WaitGroup
	serveWG.Add(2)
	go func() { defer serveWG.Done(); _ = mgr.Serve(l1, nil) }()
	go func() { defer serveWG.Done(); _ = mgr.Serve(l2, nil) }()
	defer func() {
		l1.Close()
		l2.Close()
		serveWG.Wait()
	}()

	roundTrip := func(addr string, msg string) {
		t.Helper()
		cli, err := net.Dial("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer cli.Close()
		_ = cli.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := cli.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 128)
		n, err := cli.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("echo %s: got %q err=%v", addr, buf[:n], err)
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 20 {
			roundTrip(l1.LocalAddr().String(), fmt.Sprintf("l1-%d", i))
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 20 {
			roundTrip(l2.LocalAddr().String(), fmt.Sprintf("l2-%d", i))
		}
	}()
	wg.Wait()

	stats1 := mgr.Stats()
	if stats1.Opened["direct_a"] == 0 || stats1.Opened["direct_b"] == 0 {
		t.Fatalf("expected both outbounds opened: %+v", stats1.Opened)
	}

	// Hot reload: route target1 to direct_b, wait for short UDPTimeout expiry, then send again.
	cfg2 := cfg
	cfg2.Routing = config.Routing{
		Rules: []config.Rule{
			{Network: "udp", Outbound: "direct_b"},
		},
	}
	routes2, err := routing.Open(cfg2.Routing)
	if err != nil {
		t.Fatal(err)
	}
	st.publish(cfg2, routes2, nil, geodata.Manifest{})

	beforeB := mgr.Stats().Opened["direct_b"]
	roundTrip(l1.LocalAddr().String(), "after-reload")
	if afterB := mgr.Stats().Opened["direct_b"]; afterB <= beforeB {
		t.Fatalf("expected reloaded route direct_b to open new session: before=%d after=%d", beforeB, afterB)
	}
}

func assertUDPLookupMatchesOracle(t *testing.T, st *state, targets []netip.AddrPort) {
	t.Helper()
	snap := st.loadSnapshot()
	lookup := st.newUDPLookup()
	for pass := range 2 {
		for _, target := range targets {
			wantName, wantErr := snap.routes.Select(target, "udp")
			got, gotErr := lookup.Resolve(target)
			if (gotErr != nil) != (wantErr != nil) {
				t.Fatalf("pass=%d target=%s err mismatch: got=%v want=%v", pass, target, gotErr, wantErr)
			}
			if wantErr != nil {
				continue
			}
			wantPlan := snap.udpPlans[wantName]
			if wantPlan == nil {
				t.Fatalf("missing template for outbound %q", wantName)
			}
			assertRouteEqual(t, got, *wantPlan)
		}
	}
}

func TestUDPRouteMatchesTableSelectOracle(t *testing.T) {
	geoPath := makeTestGeoIPDAT(t, "CN", "198.18.0.0/16", "2001:db8:c0::/48")
	outbounds := map[string]config.Outbound{
		"direct":  {Type: "direct"},
		"proxy":   {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		"http_fb": {Type: "http", Address: "127.0.0.1:8080", UDPFallback: "proxy"},
	}
	targets := []netip.AddrPort{
		netip.MustParseAddrPort("198.18.1.1:53"),
		netip.MustParseAddrPort("198.18.1.1:443"),
		netip.MustParseAddrPort("198.18.1.1:8443"),
		netip.MustParseAddrPort("198.18.2.9:443"),
		netip.MustParseAddrPort("198.51.100.7:443"),
		netip.MustParseAddrPort("198.51.100.7:53"),
		netip.MustParseAddrPort("10.0.0.1:443"),
		netip.MustParseAddrPort("100.64.0.1:80"),
		netip.MustParseAddrPort("[::ffff:198.18.1.1]:443"),
		netip.MustParseAddrPort("[::ffff:198.51.100.7]:53"),
		netip.MustParseAddrPort("[2001:db8:c0::1]:443"),
		netip.MustParseAddrPort("[2001:db8:1::1]:8443"),
		netip.MustParseAddrPort("[fe80::1%eth0]:443"),
		netip.MustParseAddrPort("[fe80::1%eth1]:443"),
		netip.MustParseAddrPort("203.0.113.10:1"),
		netip.MustParseAddrPort("203.0.113.10:65535"),
	}

	cases := []struct {
		name    string
		geoIPDB string
		rules   []config.Rule
	}{
		{
			name: "fixed-single-default",
			rules: []config.Rule{
				{Network: "tcp", CIDR: netip.MustParsePrefix("198.18.0.0/16"), PortFirst: 443, PortLast: 443, Outbound: "proxy"},
				{Outbound: "direct"},
				{Network: "udp", PortFirst: 53, PortLast: 53, Outbound: "proxy"}, // unreachable
			},
		},
		{
			name:    "ip-only-cidr-geoip-private",
			geoIPDB: geoPath,
			rules: []config.Rule{
				{Network: "tcp", PortFirst: 443, PortLast: 443, Outbound: "proxy"},
				{GeoIP: "private", Outbound: "direct"},
				{GeoIP: "CN", Outbound: "http_fb"},
				{CIDR: netip.MustParsePrefix("198.51.100.0/24"), Outbound: "proxy"},
				{Outbound: "direct"},
			},
		},
		{
			name: "port-only",
			rules: []config.Rule{
				{Network: "tcp", CIDR: netip.MustParsePrefix("198.18.0.0/16"), Outbound: "proxy"},
				{Network: "udp", PortFirst: 53, PortLast: 53, Outbound: "direct"},
				{PortFirst: 400, PortLast: 500, Outbound: "http_fb"},
				{Outbound: "proxy"},
			},
		},
		{
			name: "mixed-ip-and-port",
			rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("198.18.1.0/24"), Outbound: "direct"},
				{Network: "udp", PortFirst: 443, PortLast: 443, Outbound: "proxy"},
				{Outbound: "http_fb"},
			},
		},
		{
			name: "no-udp-route",
			rules: []config.Rule{
				{Network: "tcp", Outbound: "direct"},
			},
		},
		{
			name: "partial-match-with-no-fallback",
			rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("198.18.0.0/16"), Outbound: "direct"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Config{
				Capture:   config.Capture{Mode: "off"},
				Outbounds: outbounds,
				Routing:   config.Routing{GeoIPDB: tc.geoIPDB, Rules: tc.rules},
			}
			st := makeUDPTestState(t, cfg, 1, nil)
			assertUDPLookupMatchesOracle(t, st, targets)
		})
	}
}

func TestUDPRouteSimplifiedKeyStatsAndCrossModeReload(t *testing.T) {
	outbounds := map[string]config.Outbound{
		"direct":  {Type: "direct"},
		"proxy":   {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		"http_fb": {Type: "http", Address: "127.0.0.1:8080", UDPFallback: "proxy"},
	}

	// 1. Start with Fixed mode (TCP rules + unconditional UDP fallback -> http_fb).
	cfgFixed := config.Config{
		Capture:   config.Capture{Mode: "off"},
		Outbounds: outbounds,
		Routing: config.Routing{
			Rules: []config.Rule{
				{Network: "tcp", CIDR: netip.MustParsePrefix("10.0.0.0/8"), Outbound: "direct"},
				{Outbound: "http_fb"},
			},
		},
	}
	st := makeUDPTestState(t, cfgFixed, 1, nil)
	if snap := st.loadSnapshot(); snap.udpKeyMode != routing.UDPKeyFixed || snap.useUDPL2 {
		t.Fatalf("fixed mode snapshot invalid: mode=%v useL2=%v", snap.udpKeyMode, snap.useUDPL2)
	}
	lookup := st.newUDPLookupWithMode(udpCacheAuto)
	stats := &udpLookupStats{}
	lookup.stats = stats

	for i := range 64 {
		target := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, byte(i + 1)}), uint16(1000+i))
		r, err := lookup.Resolve(target)
		if err != nil || r.Selected != "http_fb" || r.Name != "proxy" {
			t.Fatalf("fixed resolve %s: %+v err=%v", target, r, err)
		}
	}
	if stats.fixedHits != 64 || stats.selectCalls != 0 || lookup.l2 != nil {
		t.Fatalf("fixed mode stats=%+v l2=%v", *stats, lookup.l2 != nil)
	}

	// 2. Reload to IP-only mode with 16 rules (L2 enabled): 128 IPs x 16 rotating ports = 2048 calls.
	ipRules := make([]config.Rule, 0, 16)
	for i := range 14 {
		ipRules = append(ipRules, config.Rule{
			Network:  "udp",
			CIDR:     netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24),
			Outbound: "proxy",
		})
	}
	ipRules = append(ipRules,
		config.Rule{Network: "udp", CIDR: netip.MustParsePrefix("198.18.0.0/16"), Outbound: "direct"},
		config.Rule{Network: "udp", Outbound: "http_fb"},
	)
	cfgIP := cfgFixed
	cfgIP.Routing = config.Routing{Rules: ipRules}
	tIP, err := routing.Open(cfgIP.Routing)
	if err != nil {
		t.Fatal(err)
	}
	st.publish(cfgIP, tIP, nil, geodata.Manifest{})
	if snap := st.loadSnapshot(); snap.udpKeyMode != routing.UDPKeyIP || !snap.useUDPL2 {
		t.Fatalf("IP mode snapshot invalid: mode=%v useL2=%v", snap.udpKeyMode, snap.useUDPL2)
	}

	*stats = udpLookupStats{}
	// Same IP with 32 rotating ports: 1 select + 31 L1 hits!
	for p := range 32 {
		r, err := lookup.Resolve(netip.AddrPortFrom(netip.MustParseAddr("198.18.1.1"), uint16(20000+p)))
		if err != nil || r.Name != "direct" {
			t.Fatalf("ip-only same-ip err=%v route=%+v", err, r)
		}
	}
	if stats.selectCalls != 1 || stats.l1Hits != 31 {
		t.Fatalf("same-IP rotating-port stats=%+v, want select=1 l1=31", *stats)
	}

	// IPv6 zone separation must still preserve zone in key and resolve accurately.
	for _, zTarget := range []string{"[fe80::1%eth0]:443", "[fe80::1%eth0]:8443", "[fe80::1%eth1]:443"} {
		ap := netip.MustParseAddrPort(zTarget)
		r, err := lookup.Resolve(ap)
		if err != nil || r.Selected != "http_fb" || r.Name != "proxy" {
			t.Fatalf("zone target %s: %+v err=%v", zTarget, r, err)
		}
	}

	// 128 distinct IPs x 8 rotating ports: L2 must serve majority without re-selecting per port.
	*stats = udpLookupStats{}
	for round := range 8 {
		for ip := range 128 {
			ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 2, byte(ip)}), uint16(30000+round*128+ip))
			r, err := lookup.Resolve(ap)
			if err != nil || r.Name != "direct" {
				t.Fatalf("128-ip round=%d ip=%d: %+v err=%v", round, ip, r, err)
			}
		}
	}
	if stats.l2Hits == 0 || stats.selectCalls >= 512 {
		t.Fatalf("expected strong L2 reuse across rotating ports on 128 IPs, got stats=%+v", *stats)
	}

	// 3. Reload to Port-only mode with 10 rules (L2 enabled): 4096 distinct IPs on 4 ports.
	portRules := make([]config.Rule, 0, 10)
	for i := range 8 {
		p := uint16(40000 + i)
		portRules = append(portRules, config.Rule{Network: "udp", PortFirst: p, PortLast: p, Outbound: "proxy"})
	}
	portRules = append(portRules,
		config.Rule{Network: "udp", PortFirst: 53, PortLast: 53, Outbound: "direct"},
		config.Rule{Network: "udp", Outbound: "http_fb"},
	)
	cfgPort := cfgFixed
	cfgPort.Routing = config.Routing{Rules: portRules}
	tPort, err := routing.Open(cfgPort.Routing)
	if err != nil {
		t.Fatal(err)
	}
	st.publish(cfgPort, tPort, nil, geodata.Manifest{})
	if snap := st.loadSnapshot(); snap.udpKeyMode != routing.UDPKeyPort || !snap.useUDPL2 {
		t.Fatalf("Port mode snapshot invalid: mode=%v useL2=%v", snap.udpKeyMode, snap.useUDPL2)
	}
	*stats = udpLookupStats{}
	testPorts := []uint16{1, 53, 40000, 65535}
	for i := range 400 {
		p := testPorts[i%len(testPorts)]
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), p)
		wantName, err := tPort.Select(ap, "udp")
		if err != nil {
			t.Fatal(err)
		}
		got, err := lookup.Resolve(ap)
		if err != nil || got.Selected != wantName {
			t.Fatalf("port-only %s: got=%+v want=%s err=%v", ap, got, wantName, err)
		}
	}
	if stats.selectCalls > 4 {
		t.Fatalf("port-only 4 ports across 400 IPs should select <=4 times, got stats=%+v", *stats)
	}

	// 4. Reload to Full mode (mixed IP + Port), then back to Fixed (must release L2).
	cfgMixed := cfgFixed
	cfgMixed.Routing = config.Routing{
		Rules: []config.Rule{
			{Network: "udp", CIDR: netip.MustParsePrefix("198.18.1.0/24"), PortFirst: 443, PortLast: 443, Outbound: "direct"},
			{Network: "udp", Outbound: "proxy"},
		},
	}
	tMixed, err := routing.Open(cfgMixed.Routing)
	if err != nil {
		t.Fatal(err)
	}
	st.publish(cfgMixed, tMixed, nil, geodata.Manifest{})
	if snap := st.loadSnapshot(); snap.udpKeyMode != routing.UDPKeyFull {
		t.Fatalf("mixed mode snapshot invalid: mode=%v", snap.udpKeyMode)
	}
	assertUDPLookupMatchesOracle(t, st, []netip.AddrPort{
		netip.MustParseAddrPort("198.18.1.5:443"),
		netip.MustParseAddrPort("198.18.1.5:8443"),
		netip.MustParseAddrPort("198.18.2.5:443"),
	})

	tFixed2, err := routing.Open(cfgFixed.Routing)
	if err != nil {
		t.Fatal(err)
	}
	st.publish(cfgFixed, tFixed2, nil, geodata.Manifest{})
	if _, err := lookup.Resolve(netip.MustParseAddrPort("198.18.1.5:443")); err != nil {
		t.Fatal(err)
	}
	if lookup.l2 != nil {
		t.Fatal("L2 table was not released after reload back to Fixed mode")
	}
}
