package capture

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"proxy.local/m0/internal/config"
)

func TestGlobalRulesAndScope(t *testing.T) {
	c := config.Capture{Mode: "local", Scope: "global", IPv4: true, IPv6: true, Port: 15080, UDP: true}
	rules := nftRules("test", c)
	for _, required := range []string{"type route hook output", "ct direction reply return", "meta l4proto tcp tcp dport != 53", "tproxy ip to :15080", "tproxy ip6 to :15080", "meta skuid", "iifname != \"lo\" return"} {
		if !strings.Contains(rules, required) {
			t.Fatalf("missing %q:\n%s", required, rules)
		}
	}
	if strings.Contains(rules, "redirect") {
		t.Fatal("TCP still uses REDIRECT")
	}
	for _, network := range []string{"tcp", "udp"} {
		for _, target := range []string{"8.8.8.8:22", "[2001:4860:4860::8888]:65535"} {
			if !scopeAllows(c, netip.MustParseAddrPort(target), network) {
				t.Fatal("global target rejected")
			}
		}
		if scopeAllows(c, netip.MustParseAddrPort("8.8.8.8:53"), network) {
			t.Fatal("DNS captured without opt-in")
		}
	}
	c.UDP = false
	c.DNSHijack = true
	if scopeAllows(c, netip.MustParseAddrPort("8.8.8.8:443"), "udp") || !scopeAllows(c, netip.MustParseAddrPort("8.8.8.8:53"), "udp") {
		t.Fatal("UDP/DNS switches ignored")
	}
	rules = nftRules("test", c)
	if !strings.Contains(rules, "udp dport 53") {
		t.Fatal("DNS-only UDP rule missing")
	}
	c.Mode = "gateway"
	c.Interfaces = []string{"eth0"}
	rules = nftRules("test", c)
	if !strings.Contains(rules, `iifname "eth0"`) || !strings.Contains(rules, "hook output") || !strings.Contains(rules, "chain gateway_capture") {
		t.Fatal("gateway scope incorrect")
	}
	c.Scope = "lab"
	c.CIDRs = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")}
	c.Ports = []uint16{443}
	rules = nftRules("test", c)
	if !strings.Contains(rules, `iifname "eth0"`) || strings.Contains(rules, "hook output") {
		t.Fatal("lab gateway scope incorrect")
	}
}

func TestNamespaceOptIn(t *testing.T) {
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkNamespace(current, true); err != nil {
		t.Fatal(err)
	}
	if err := checkNamespace("", true); err != nil {
		t.Fatal(err)
	}
	if checkNamespace("net:[0]", true) == nil {
		t.Fatal("namespace mismatch accepted")
	}
	if checkNamespace("") == nil {
		t.Fatal("lab missing namespace accepted")
	}
}

func TestLimitedTCPUsesTProxy(t *testing.T) {
	c := config.Capture{Mode: "local", IPv4: true, Port: 15080, CIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")}, Ports: []uint16{443}}
	rules := nftRules("test", c)
	if strings.Contains(rules, "redirect") || !strings.Contains(rules, "tcp dport 443 tproxy ip") {
		t.Fatal(rules)
	}
	if scopeAllows(c, netip.MustParseAddrPort("198.18.0.1:80"), "tcp") || scopeAllows(c, netip.MustParseAddrPort("8.8.8.8:443"), "tcp") {
		t.Fatal("limited scope expanded")
	}
}

func TestGlobalLinuxBypassesPrivateLANAndPreservesLocalDNS(t *testing.T) {
	c := config.Capture{Mode: "local", Scope: "global", IPv4: true, IPv6: true, Port: 15080, UDP: true}
	rules := nftRules("test", c)
	for _, want := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing private LAN exclusion %q:\n%s", want, rules)
		}
	}
	for _, lan := range []string{"192.168.1.10:445", "10.0.0.5:80", "172.16.0.10:443", "[fd00::1]:445", "[fc00::1]:80", "192.168.1.1:53", "[fe80::1]:53", "[fd00::1]:53"} {
		if scopeAllows(c, netip.MustParseAddrPort(lan), "tcp") || scopeAllows(c, netip.MustParseAddrPort(lan), "udp") {
			t.Fatalf("LAN/local target %s captured without DNSHijack", lan)
		}
	}

	c.DNSHijack = true
	rules = nftRules("test", c)
	if !strings.Contains(rules, "192.168.0.0/16 } tcp dport != 53 return") ||
		!strings.Contains(rules, "::1/128, fe80::/10, fc00::/7 } udp dport != 53 return") {
		t.Fatalf("missing port-53 exemption for local/LAN DNS:\n%s", rules)
	}
	for _, dns := range []string{"192.168.1.1:53", "127.0.0.53:53", "[fe80::1]:53", "[fd00::1]:53"} {
		if !scopeAllows(c, netip.MustParseAddrPort(dns), "udp") || !scopeAllows(c, netip.MustParseAddrPort(dns), "tcp") {
			t.Fatalf("local/LAN DNS %s blocked from DNSHijack", dns)
		}
	}
	for _, nonDNS := range []string{"192.168.1.1:445", "127.0.0.1:8080", "[fe80::1]:80", "[fd00::1]:445"} {
		if scopeAllows(c, netip.MustParseAddrPort(nonDNS), "tcp") {
			t.Fatalf("non-DNS local target %s captured when DNSHijack enabled", nonDNS)
		}
	}
}

func TestGatewayRulesAndSelfCapture(t *testing.T) {
	c := config.Capture{Mode: "gateway", Scope: "gateway", IPv4: true, IPv6: true, Port: 15080, UDP: true}
	rules := nftRules("test", c)
	for _, want := range []string{
		"chain local_upstreams",
		"chain local_output",
		"chain local_capture",
		"chain gateway_capture",
		`iifname "lo" return`,
		"fib daddr type { broadcast, anycast, multicast } return",
		"fib daddr type local return",
		"ct direction reply return",
		"jump local_upstreams",
		"tproxy ip to :15080",
		"tproxy ip6 to :15080",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q:\n%s", want, rules)
		}
	}
	_, gatewayChain, found := strings.Cut(rules, "chain gateway_capture")
	if !found {
		t.Fatalf("missing gateway_capture chain:\n%s", rules)
	}
	if strings.Contains(gatewayChain, "meta skuid") {
		t.Fatalf("prerouting gateway_capture must not use meta skuid:\n%s", gatewayChain)
	}

	c.Interfaces = []string{"eth0", "br-lan"}
	c.DNSHijack = true
	rules = nftRules("test", c)
	for _, want := range []string{
		`iifname "eth0"`,
		`iifname "br-lan"`,
		"fib daddr type local meta l4proto != { tcp, udp } return",
		"fib daddr type local tcp dport != 53 return",
		"fib daddr type local udp dport != 53 return",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q:\n%s", want, rules)
		}
	}
	if !scopeAllows(c, netip.MustParseAddrPort("192.168.1.1:53"), "udp") || !scopeAllows(c, netip.MustParseAddrPort("8.8.8.8:443"), "tcp") {
		t.Fatal("gateway scopeAllows rejected valid traffic")
	}
	if scopeAllows(c, netip.MustParseAddrPort("192.168.1.1:445"), "tcp") {
		t.Fatal("gateway scopeAllows captured non-DNS private LAN traffic")
	}

	lab := config.Capture{Mode: "gateway", Scope: "lab", IPv4: true, Port: 15080, Interfaces: []string{"eth0"}, CIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")}, Ports: []uint16{443}}
	labRules := nftRules("test", lab)
	if strings.Contains(labRules, "hook output") || strings.Contains(labRules, "local_upstreams") || !strings.Contains(labRules, "chain gateway_capture") {
		t.Fatalf("lab gateway rules unexpected:\n%s", labRules)
	}
}

func TestRawNotrackChainsForUDPReplyInjection(t *testing.T) {
	wantRaw := []string{
		"chain raw_output {",
		"type filter hook output priority raw; policy accept;",
		"meta mark & 0x20000000 != 0 meta l4proto udp fib saddr type != local notrack",
		"chain raw_prerouting {",
		"type filter hook prerouting priority raw; policy accept;",
		`iifname "lo" meta l4proto udp fib saddr type != local notrack`,
	}

	for _, tc := range []struct {
		name    string
		capture config.Capture
		want    bool
	}{
		{
			name:    "local global udp",
			capture: config.Capture{Mode: "local", Scope: "global", IPv4: true, IPv6: true, Port: 15080, UDP: true},
			want:    true,
		},
		{
			name:    "local global dns hijack only",
			capture: config.Capture{Mode: "local", Scope: "global", IPv4: true, Port: 15080, DNSHijack: true},
			want:    true,
		},
		{
			name:    "local lab udp",
			capture: config.Capture{Mode: "local", Scope: "lab", IPv4: true, Port: 15080, UDP: true, CIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")}, Ports: []uint16{443}},
			want:    true,
		},
		{
			name:    "gateway host scope udp",
			capture: config.Capture{Mode: "gateway", Scope: "gateway", IPv4: true, IPv6: true, Port: 15080, UDP: true},
			want:    true,
		},
		{
			name:    "local tcp only omits raw notrack",
			capture: config.Capture{Mode: "local", Scope: "global", IPv4: true, Port: 15080},
			want:    false,
		},
		{
			name:    "gateway lab udp omits raw notrack",
			capture: config.Capture{Mode: "gateway", Scope: "lab", IPv4: true, Port: 15080, UDP: true, Interfaces: []string{"eth0"}, CIDRs: []netip.Prefix{netip.MustParsePrefix("198.18.0.0/16")}, Ports: []uint16{443}},
			want:    false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := nftRules("test", tc.capture)
			if tc.want {
				for _, snippet := range wantRaw {
					if !strings.Contains(rules, snippet) {
						t.Fatalf("missing %q:\n%s", snippet, rules)
					}
				}
				return
			}
			for _, forbidden := range []string{"chain raw_output", "chain raw_prerouting", "notrack"} {
				if strings.Contains(rules, forbidden) {
					t.Fatalf("unexpected %q:\n%s", forbidden, rules)
				}
			}
		})
	}
}
