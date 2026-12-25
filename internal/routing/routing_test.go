package routing

import (
	"net/netip"
	"os"
	"testing"

	"proxy.local/m0/internal/config"
)

func TestFirstMatch(t *testing.T) {
	table := &Table{rules: []config.Rule{
		{CIDR: netip.MustParsePrefix("10.0.0.0/8"), PortFirst: 443, PortLast: 443, Outbound: "cidr"},
		{GeoIP: "private", Outbound: "private"},
		{Outbound: "fallback"},
	}}
	for address, want := range map[string]string{
		"[::ffff:10.0.0.1]:443": "cidr",
		"10.0.0.1:80":           "private",
		"[fd00::1]:443":         "private",
		"198.51.100.1:80":       "fallback",
	} {
		got, err := table.Select(netip.MustParseAddrPort(address), "tcp")
		if err != nil || got != want {
			t.Errorf("select %s = %q, %v; want %q", address, got, err, want)
		}
	}
}

func TestCountryDAT(t *testing.T) {
	database := os.Getenv("PROXY_TEST_GEOIP_DAT")
	if database == "" {
		t.Skip("set PROXY_TEST_GEOIP_DAT to a v2ray GeoIP DAT file")
	}
	table, err := Open(config.Routing{GeoIPDB: database, Rules: []config.Rule{
		{GeoIP: "CN", Outbound: "country"},
		{Outbound: "fallback"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer table.Close()
	for address, want := range map[string]string{
		"223.5.5.5:443":    "country",
		"198.51.100.1:443": "fallback",
	} {
		got, err := table.Select(netip.MustParseAddrPort(address), "tcp")
		if err != nil || got != want {
			t.Errorf("select %s = %q, %v; want %q", address, got, err, want)
		}
	}
}

func TestUDPProfileModes(t *testing.T) {
	var nilTable *Table
	if got := nilTable.UDPProfile(); got.Mode != UDPKeyFull || got.Reachable != 0 || got.HasGeoIPDB {
		t.Fatalf("nil table profile = %+v", got)
	}

	cases := []struct {
		name      string
		rules     []config.Rule
		wantMode  UDPKeyMode
		wantFixed string
		wantReach int
	}{
		{
			name:      "empty",
			rules:     nil,
			wantMode:  UDPKeyFull,
			wantReach: 0,
		},
		{
			name: "tcp-only-no-udp-route",
			rules: []config.Rule{
				{Network: "tcp", Outbound: "direct"},
			},
			wantMode:  UDPKeyFull,
			wantReach: 0,
		},
		{
			name: "tcp-skipped-then-unconditional-fixed",
			rules: []config.Rule{
				{Network: "tcp", CIDR: netip.MustParsePrefix("10.0.0.0/8"), PortFirst: 443, PortLast: 443, Outbound: "proxy"},
				{Outbound: "direct"},
				{Network: "udp", PortFirst: 53, PortLast: 53, Outbound: "proxy"}, // unreachable
			},
			wantMode:  UDPKeyFixed,
			wantFixed: "direct",
			wantReach: 1,
		},
		{
			name: "same-outbound-with-unconditional-fixed",
			rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("10.0.0.0/8"), Outbound: "direct"},
				{Network: "udp", PortFirst: 53, PortLast: 53, Outbound: "direct"},
				{Network: "udp", Outbound: "direct"},
			},
			wantMode:  UDPKeyFixed,
			wantFixed: "direct",
			wantReach: 3,
		},
		{
			name: "same-outbound-without-unconditional-is-not-fixed",
			rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("10.0.0.0/8"), Outbound: "direct"},
			},
			wantMode:  UDPKeyIP,
			wantReach: 1,
		},
		{
			name: "ip-only-cidr-and-private-stops-at-fallback",
			rules: []config.Rule{
				{Network: "tcp", PortFirst: 443, PortLast: 443, Outbound: "proxy"},
				{GeoIP: "private", Outbound: "direct"},
				{CIDR: netip.MustParsePrefix("198.18.0.0/16"), Outbound: "proxy"},
				{Outbound: "direct"},
				{Network: "udp", PortFirst: 8443, PortLast: 8443, Outbound: "proxy"}, // unreachable
			},
			wantMode:  UDPKeyIP,
			wantReach: 3,
		},
		{
			name: "port-only",
			rules: []config.Rule{
				{Network: "tcp", CIDR: netip.MustParsePrefix("10.0.0.0/8"), Outbound: "direct"},
				{Network: "udp", PortFirst: 53, PortLast: 53, Outbound: "direct"},
				{PortFirst: 400, PortLast: 500, Outbound: "proxy"},
				{Outbound: "direct"},
			},
			wantMode:  UDPKeyPort,
			wantReach: 3,
		},
		{
			name: "mixed-ip-and-port-separate-rules",
			rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("198.18.0.0/16"), Outbound: "direct"},
				{Network: "udp", PortFirst: 443, PortLast: 443, Outbound: "proxy"},
				{Outbound: "direct"},
			},
			wantMode:  UDPKeyFull,
			wantReach: 3,
		},
		{
			name: "mixed-ip-and-port-same-rule",
			rules: []config.Rule{
				{Network: "udp", CIDR: netip.MustParsePrefix("198.18.0.0/16"), PortFirst: 443, PortLast: 443, Outbound: "direct"},
				{Outbound: "proxy"},
			},
			wantMode:  UDPKeyFull,
			wantReach: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			table := &Table{rules: tc.rules}
			got := table.UDPProfile()
			if got.Mode != tc.wantMode || got.FixedOutbound != tc.wantFixed || got.Reachable != tc.wantReach {
				t.Fatalf("UDPProfile() = %+v, want mode=%v fixed=%q reachable=%d",
					got, tc.wantMode, tc.wantFixed, tc.wantReach)
			}
		})
	}
}

func TestUDPProfileRandomizedEquivalence(t *testing.T) {
	// Deterministic LCG for reproducible randomized rule/target equivalence checks.
	var seed uint64 = 0x20261225
	next := func() uint64 {
		seed = seed*6364136223846793005 + 1442695040888963407
		return seed >> 32
	}

	cidrs := []netip.Prefix{
		netip.MustParsePrefix("198.18.0.0/24"),
		netip.MustParsePrefix("198.18.1.0/24"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("fe80::/10"),
	}
	ports := [][2]uint16{{53, 53}, {443, 443}, {1000, 2000}, {65535, 65535}, {1, 1}}
	outbounds := []string{"direct", "proxy_a", "proxy_b"}
	networks := []string{"", "udp", "tcp"}

	testIPs := []netip.Addr{
		netip.MustParseAddr("198.18.0.5"),
		netip.MustParseAddr("198.18.1.9"),
		netip.MustParseAddr("198.51.100.7"),
		netip.MustParseAddr("10.1.2.3"),
		netip.MustParseAddr("100.64.0.9"),
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::ffff:198.18.0.5"),
		netip.MustParseAddr("2001:db8:1::42"),
		netip.MustParseAddr("2001:db8:2::42"),
		netip.MustParseAddr("fe80::1%eth0"),
		netip.MustParseAddr("fe80::1%eth1"),
	}
	testPorts := []uint16{1, 53, 80, 443, 1000, 1500, 2000, 8443, 65535}

	for iter := range 200 {
		nRules := int(next()%8) + 1
		rules := make([]config.Rule, 0, nRules+1)
		for range nRules {
			r := config.Rule{
				Network:  networks[next()%uint64(len(networks))],
				Outbound: outbounds[next()%uint64(len(outbounds))],
			}
			kind := next() % 6
			switch kind {
			case 0:
				r.CIDR = cidrs[next()%uint64(len(cidrs))]
			case 1:
				r.GeoIP = "private"
			case 2:
				pr := ports[next()%uint64(len(ports))]
				r.PortFirst, r.PortLast = pr[0], pr[1]
			case 3:
				r.CIDR = cidrs[next()%uint64(len(cidrs))]
				pr := ports[next()%uint64(len(ports))]
				r.PortFirst, r.PortLast = pr[0], pr[1]
			case 4:
				// Unconditional rule
			case 5:
				r.GeoIP = "ZZ" // unloaded country code
			}
			rules = append(rules, r)
		}
		if next()%2 == 0 {
			rules = append(rules, config.Rule{Outbound: outbounds[next()%uint64(len(outbounds))]})
		}

		table := &Table{rules: rules}
		prof := table.UDPProfile()

		// Build equivalence map from simplified key to expected (outbound, hasErr).
		type outcome struct {
			out    string
			hasErr bool
		}
		seen := make(map[netip.AddrPort]outcome)
		for _, ip := range testIPs {
			for _, port := range testPorts {
				target := netip.AddrPortFrom(ip, port)
				gotOut, gotErr := table.Select(target, "udp")
				cur := outcome{out: gotOut, hasErr: gotErr != nil}

				switch prof.Mode {
				case UDPKeyFixed:
					if cur.hasErr || cur.out != prof.FixedOutbound {
						t.Fatalf("iter=%d Fixed mismatch for %s: Select=(%q,%v), Fixed=%q rules=%+v",
							iter, target, gotOut, gotErr, prof.FixedOutbound, rules)
					}
				case UDPKeyIP:
					key := netip.AddrPortFrom(target.Addr().Unmap(), 0)
					if prev, ok := seen[key]; ok && prev != cur {
						t.Fatalf("iter=%d UDPKeyIP collision for %s (key=%s): got=%+v prev=%+v rules=%+v",
							iter, target, key, cur, prev, rules)
					}
					seen[key] = cur
				case UDPKeyPort:
					key := netip.AddrPortFrom(netip.Addr{}, port)
					if prev, ok := seen[key]; ok && prev != cur {
						t.Fatalf("iter=%d UDPKeyPort collision for %s (key=%s): got=%+v prev=%+v rules=%+v",
							iter, target, key, cur, prev, rules)
					}
					seen[key] = cur
				}
			}
		}
	}
}
