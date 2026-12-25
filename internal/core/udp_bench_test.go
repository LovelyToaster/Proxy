package core

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
)

func makeBenchUDPState(tb testing.TB, ruleCount int, matchFirst bool) *state {
	tb.Helper()
	rules := make([]config.Rule, 0, ruleCount)
	if matchFirst {
		rules = append(rules, config.Rule{
			Network:  "udp",
			CIDR:     netip.MustParsePrefix("198.18.0.0/16"),
			Outbound: "direct",
		})
	}
	nonMatchCount := ruleCount - 1
	for i := range nonMatchCount {
		b2 := byte((i >> 8) & 0xff)
		b3 := byte(i & 0xff)
		prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, b2, b3, 0}), 24)
		rules = append(rules, config.Rule{
			Network:  "udp",
			CIDR:     prefix,
			Outbound: "proxy",
		})
	}
	if !matchFirst {
		rules = append(rules, config.Rule{
			Network:  "udp",
			CIDR:     netip.MustParsePrefix("198.18.0.0/16"),
			Outbound: "direct",
		})
	}
	cfg := config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct": {Type: "direct"},
			"proxy":  {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		},
		Routing: config.Routing{Rules: rules},
		Network: config.Network{
			MaxUDPSessions: 1024,
			ConnectTimeout: time.Second,
			UDPTimeout:     5 * time.Second,
		},
	}
	table, err := routing.Open(cfg.Routing)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { table.Close() })
	st := &state{
		cfg:        cfg,
		routes:     table,
		generation: 1,
	}
	st.snap.Store(st.buildRouteSnapshot(cfg, table, 1))
	return st
}

func makeBenchTargets(count int, distinctIP bool) []netip.AddrPort {
	targets := make([]netip.AddrPort, count)
	for i := range count {
		if distinctIP {
			b2 := byte((i >> 8) & 0xff)
			b3 := byte(i & 0xff)
			targets[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, b2, b3}), 443)
		} else {
			targets[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, 1}), uint16(10000+i))
		}
	}
	return targets
}

func BenchmarkUDPRoute(b *testing.B) {
	modes := []struct {
		name string
		mode udpCacheMode
	}{
		{name: "auto", mode: udpCacheAuto},
		{name: "template", mode: udpCacheTemplateOnly},
		{name: "l1", mode: udpCacheL1Only},
		{name: "l1l2", mode: udpCacheL1L2},
	}
	for _, ruleCount := range []int{4, 8, 16, 64} {
		st := makeBenchUDPState(b, ruleCount, false)
		for _, targetCount := range []int{1, 128, 4096} {
			targets := makeBenchTargets(targetCount, false)
			for _, m := range modes {
				// Compare all 4 strategies at key points; keep auto everywhere.
				if m.mode != udpCacheAuto && !(ruleCount == 4 || ruleCount == 8 || ruleCount == 64) {
					continue
				}
				b.Run(fmt.Sprintf("mode=%s/rules=%d/targets=%d", m.name, ruleCount, targetCount), func(b *testing.B) {
					lookup := st.newUDPLookupWithMode(m.mode)
					// Warm up cache before timing.
					for _, t := range targets {
						if _, err := lookup.Resolve(t); err != nil {
							b.Fatal(err)
						}
					}
					b.ReportAllocs()
					i := 0
					for b.Loop() {
						t := targets[i%len(targets)]
						i++
						route, err := lookup.Resolve(t)
						if err != nil || route.Name != "direct" {
							b.Fatalf("route=%+v err=%v", route, err)
						}
					}
				})
			}
		}
	}
	// Early-match case: first rule matches immediately.
	stEarly := makeBenchUDPState(b, 64, true)
	targets := makeBenchTargets(128, false)
	for _, m := range modes {
		b.Run(fmt.Sprintf("mode=%s/rules=64/early/targets=128", m.name), func(b *testing.B) {
			lookup := stEarly.newUDPLookupWithMode(m.mode)
			for _, t := range targets {
				_, _ = lookup.Resolve(t)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				t := targets[i%len(targets)]
				i++
				route, err := lookup.Resolve(t)
				if err != nil || route.Name != "direct" {
					b.Fatalf("route=%+v err=%v", route, err)
				}
			}
		})
	}

	// Synthetic GeoIP database case (< 8 rules, auto must enable L2).
	geoPath := makeTestGeoIPDAT(b, "CN", "1.0.1.0/24", "1.0.2.0/23", "114.114.114.0/24", "198.18.0.0/16")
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
		Network: config.Network{MaxUDPSessions: 1024, ConnectTimeout: time.Second, UDPTimeout: 5 * time.Second},
	}
	stGeo := makeUDPTestState(b, geoCfg, 1, nil)
	for _, m := range modes {
		b.Run(fmt.Sprintf("mode=%s/geoip/targets=128", m.name), func(b *testing.B) {
			lookup := stGeo.newUDPLookupWithMode(m.mode)
			for _, t := range targets {
				_, _ = lookup.Resolve(t)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				t := targets[i%len(targets)]
				i++
				route, err := lookup.Resolve(t)
				if err != nil || route.Name != "direct" {
					b.Fatalf("route=%+v err=%v", route, err)
				}
			}
		})
	}

	// Matrix covering rotating ports across 1, 128, and 4096 distinct IPs on 64 IP-only CIDR rules.
	st64 := makeBenchUDPState(b, 64, false)
	for _, ipCount := range []int{1, 128, 4096} {
		rotTargets := makeRotatingPortTargets(ipCount, 4096)
		b.Run(fmt.Sprintf("mode=auto/rules=64/ips=%d/ports=4096", ipCount), func(b *testing.B) {
			lookup := st64.newUDPLookupWithMode(udpCacheAuto)
			for _, t := range rotTargets {
				if _, err := lookup.Resolve(t); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				t := rotTargets[i%len(rotTargets)]
				i++
				route, err := lookup.Resolve(t)
				if err != nil || route.Name != "direct" {
					b.Fatalf("route=%+v err=%v", route, err)
				}
			}
		})
	}

	// Fixed-outbound rule set (TCP rules + unconditional UDP fallback).
	stFixed := makeUDPTestState(b, config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct": {Type: "direct"},
			"proxy":  {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		},
		Routing: config.Routing{
			Rules: []config.Rule{
				{Network: "tcp", CIDR: netip.MustParsePrefix("10.0.0.0/8"), Outbound: "proxy"},
				{Outbound: "direct"},
			},
		},
	}, 1, nil)
	fixedTargets := makeRotatingPortTargets(4096, 4096)
	b.Run("mode=auto/fixed/ips=4096/ports=4096", func(b *testing.B) {
		lookup := stFixed.newUDPLookupWithMode(udpCacheAuto)
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			t := fixedTargets[i%len(fixedTargets)]
			i++
			route, err := lookup.Resolve(t)
			if err != nil || route.Name != "direct" {
				b.Fatalf("route=%+v err=%v", route, err)
			}
		}
	})

	// Port-only rule set across 4096 distinct IPs and 8 active ports.
	portRules := make([]config.Rule, 0, 16)
	for p := range 15 {
		port := uint16(20000 + p)
		portRules = append(portRules, config.Rule{Network: "udp", PortFirst: port, PortLast: port, Outbound: "proxy"})
	}
	portRules = append(portRules, config.Rule{Network: "udp", Outbound: "direct"})
	stPortOnly := makeUDPTestState(b, config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct": {Type: "direct"},
			"proxy":  {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		},
		Routing: config.Routing{Rules: portRules},
	}, 1, nil)
	portTargets := make([]netip.AddrPort, 4096)
	for i := range portTargets {
		b2 := byte((i >> 8) & 0xff)
		b3 := byte(i & 0xff)
		portTargets[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, b2, b3}), uint16(443+(i%8)))
	}
	b.Run("mode=auto/port-only/ips=4096/ports=8", func(b *testing.B) {
		lookup := stPortOnly.newUDPLookupWithMode(udpCacheAuto)
		for _, t := range portTargets {
			_, _ = lookup.Resolve(t)
		}
		b.ReportAllocs()
		i := 0
		for b.Loop() {
			t := portTargets[i%len(portTargets)]
			i++
			route, err := lookup.Resolve(t)
			if err != nil || route.Name != "direct" {
				b.Fatalf("route=%+v err=%v", route, err)
			}
		}
	})
}

func makeRotatingPortTargets(ipCount, total int) []netip.AddrPort {
	if total < ipCount {
		total = ipCount
	}
	targets := make([]netip.AddrPort, total)
	for i := range total {
		ipIdx := i % ipCount
		b2 := byte((ipIdx >> 8) & 0xff)
		b3 := byte(ipIdx & 0xff)
		port := uint16(10000 + (i % 4096))
		targets[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, b2, b3}), port)
	}
	return targets
}

func BenchmarkUDPRelayLoopback(b *testing.B) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteTo(buf[:n], addr)
		}
	}()

	target := server.LocalAddr().(*net.UDPAddr).AddrPort()
	cfg := config.Config{
		Capture: config.Capture{Mode: "off"},
		Outbounds: map[string]config.Outbound{
			"direct": {Type: "direct"},
		},
		Routing: config.Routing{
			Rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("10.0.0.0/24"), Outbound: "direct"},
				{Network: "udp", CIDR: netip.MustParsePrefix("10.0.1.0/24"), Outbound: "direct"},
				{Network: "udp", CIDR: netip.MustParsePrefix("10.0.2.0/24"), Outbound: "direct"},
				{Network: "udp", Outbound: "direct"},
			},
		},
		Network: config.Network{
			MaxUDPSessions: 16,
			ConnectTimeout: time.Second,
			UDPTimeout:     5 * time.Second,
		},
	}
	table, err := routing.Open(cfg.Routing)
	if err != nil {
		b.Fatal(err)
	}
	defer table.Close()
	st := &state{cfg: cfg, routes: table, generation: 1}
	st.snap.Store(st.buildRouteSnapshot(cfg, table, 1))

	listener, err := capture.ListenExplicitUDP(netip.MustParseAddrPort("127.0.0.1:0"), target)
	if err != nil {
		b.Fatal(err)
	}
	manager := session.NewUDPWithLookup(st.newUDPLookup)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = manager.Serve(listener, nil) }()
	defer func() { listener.Close(); <-stopped; manager.Close() }()

	client, err := net.Dial("udp4", listener.LocalAddr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	payload := make([]byte, 1200)
	payload[len(payload)-1] = 0x42
	buf := make([]byte, 2048)
	// Warm up the session.
	if _, err := client.Write(payload); err != nil {
		b.Fatal(err)
	}
	if _, err := client.Read(buf); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		if _, err := client.Write(payload); err != nil {
			b.Fatal(err)
		}
		n, err := client.Read(buf)
		if err != nil || n != len(payload) {
			b.Fatalf("read n=%d err=%v", n, err)
		}
	}
}
