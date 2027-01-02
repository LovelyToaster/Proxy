package capture

import (
	"fmt"
	"net/netip"
	"os"
	"strings"

	"proxy.local/m0/internal/config"
)

func enabledFamilies(c config.Capture) []string {
	var result []string
	if c.IPv4 {
		result = append(result, "-4")
	}
	if c.IPv6 {
		result = append(result, "-6")
	}
	return result
}

func nftRules(table string, c config.Capture, upstreams ...[]upstreamGroup) string {
	var rules strings.Builder
	fmt.Fprintf(&rules, "table inet %s {\n", table)
	if capturesLocal(c) && (c.UDP || c.DNSHijack) {
		// Prevent conntrack entries from Proxy's IP_TRANSPARENT UDP replies
		// so FullCone / P2P return packets do not match `ct direction reply return`.
		rules.WriteString("chain raw_output {\ntype filter hook output priority raw; policy accept;\n")
		fmt.Fprintf(&rules, "meta mark & 0x%x != 0 meta l4proto udp fib saddr type != local notrack\n", bypassMark)
		rules.WriteString("}\nchain raw_prerouting {\ntype filter hook prerouting priority raw; policy accept;\n")
		rules.WriteString("iifname \"lo\" meta l4proto udp fib saddr type != local notrack\n")
		rules.WriteString("}\n")
	}
	if isHostScope(c) && capturesLocal(c) {
		rules.WriteString("chain local_upstreams {\n")
		if len(upstreams) > 0 {
			rules.WriteString(upstreamRules(upstreams[0]))
		}
		rules.WriteString("}\n")
	}
	if capturesLocal(c) {
		rules.WriteString("chain local_output {\ntype route hook output priority mangle; policy accept;\n")
		writeExclusions(&rules, c, c.DNSHijack || isHostScope(c))
		if isHostScope(c) {
			rules.WriteString("jump local_upstreams\n")
		}
		// Host services must keep replying directly to inbound connections.
		rules.WriteString("ct direction reply return\n")
		writeMatches(&rules, c, "tcp", "", false)
		if c.UDP || c.DNSHijack {
			writeMatches(&rules, c, "udp", "", false)
		}
		rules.WriteString("}\nchain local_capture {\ntype filter hook prerouting priority mangle; policy accept;\n")
		fmt.Fprintf(&rules, "iifname != \"lo\" return\nmeta mark & %s != %s return\n", captureMark, captureMark)
		writeTProxy(&rules, c, "tcp", "")
		if c.UDP || c.DNSHijack {
			writeTProxy(&rules, c, "udp", "")
		}
		rules.WriteString("}\n")
	}
	if c.Mode == "gateway" {
		rules.WriteString("chain gateway_capture {\ntype filter hook prerouting priority mangle; policy accept;\n")
		rules.WriteString("iifname \"lo\" return\n")
		writeExclusions(&rules, c, false)
		if isHostScope(c) {
			rules.WriteString("fib daddr type { broadcast, anycast, multicast } return\n")
			if !c.DNSHijack {
				rules.WriteString("fib daddr type local return\n")
			} else {
				rules.WriteString("fib daddr type local meta l4proto != { tcp, udp } return\n")
				rules.WriteString("fib daddr type local tcp dport != 53 return\n")
				rules.WriteString("fib daddr type local udp dport != 53 return\n")
			}
			rules.WriteString("ct direction reply return\n")
		}
		if len(c.Interfaces) > 0 {
			for _, iface := range c.Interfaces {
				writeTProxy(&rules, c, "tcp", iface)
				if c.UDP || c.DNSHijack {
					writeTProxy(&rules, c, "udp", iface)
				}
			}
		} else {
			writeTProxy(&rules, c, "tcp", "")
			if c.UDP || c.DNSHijack {
				writeTProxy(&rules, c, "udp", "")
			}
		}
		rules.WriteString("}\n")
	}
	rules.WriteString("}\n")
	return rules.String()
}
func nftFamily(prefix netip.Prefix) string {
	if prefix.Addr().Is6() {
		return "ip6"
	}
	return "ip"
}

func writeExclusions(rules *strings.Builder, c config.Capture, includeSkuid bool) {
	if includeSkuid {
		fmt.Fprintf(rules, "meta skuid %d return\n", os.Geteuid())
	}
	fmt.Fprintf(rules, "meta mark & 0x%x != 0 return\n", bypassMark)
	rules.WriteString("ip daddr { 0.0.0.0/8, 224.0.0.0/4, 255.255.255.255 } return\n")
	rules.WriteString("ip6 daddr { ::/128, ff00::/8 } return\n")
	localV4 := "127.0.0.0/8, 169.254.0.0/16"
	localV6 := "::1/128, fe80::/10"
	if isHostScope(c) && len(c.CIDRs) == 0 {
		localV4 += ", 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16"
		localV6 += ", fc00::/7"
	}
	if !c.DNSHijack {
		fmt.Fprintf(rules, "ip daddr { %s } return\n", localV4)
		fmt.Fprintf(rules, "ip6 daddr { %s } return\n", localV6)
		return
	}
	for _, proto := range []string{"tcp", "udp"} {
		fmt.Fprintf(rules, "ip daddr { %s } %s dport != 53 return\n", localV4, proto)
		fmt.Fprintf(rules, "ip6 daddr { %s } %s dport != 53 return\n", localV6, proto)
	}
}

func writeTProxy(rules *strings.Builder, c config.Capture, network, iface string) {
	writeMatches(rules, c, network, iface, true)
}

func writeMatches(rules *strings.Builder, c config.Capture, network, iface string, transparent bool) {
	prefixes := c.CIDRs
	if isHostScope(c) && len(prefixes) == 0 {
		if c.IPv4 {
			prefixes = append(prefixes, netip.MustParsePrefix("0.0.0.0/0"))
		}
		if c.IPv6 {
			prefixes = append(prefixes, netip.MustParsePrefix("::/0"))
		}
	}
	for _, prefix := range prefixes {
		family := nftFamily(prefix)
		ports := []string{}
		if isHostScope(c) && len(c.Ports) == 0 && (network == "tcp" || c.UDP) {
			// DNS remains opt-in, even when all ordinary ports are captured.
			if c.DNSHijack {
				ports = append(ports, "")
			} else {
				ports = append(ports, fmt.Sprintf("%s dport != 53 ", network))
			}
		} else {
			for _, port := range capturePorts(c, network) {
				ports = append(ports, fmt.Sprintf("%s dport %d ", network, port))
			}
		}
		for _, port := range ports {
			if iface != "" {
				fmt.Fprintf(rules, "iifname %q ", iface)
			}
			fmt.Fprintf(rules, "%s daddr %s meta l4proto %s %s", family, prefix, network, port)
			if transparent {
				fmt.Fprintf(rules, "tproxy %s to :%d ", family, c.Port)
			}
			fmt.Fprintf(rules, "meta mark set meta mark | %s", captureMark)
			if transparent {
				rules.WriteString(" accept")
			}
			rules.WriteString("\n")
		}
	}
}
func capturePorts(c config.Capture, network string) []uint16 {
	ports := c.Ports
	if network == "udp" && !c.UDP {
		ports = nil
	}
	if c.DNSHijack {
		return append(append([]uint16(nil), ports...), 53)
	}
	return ports
}
