package windivert

import (
	"fmt"
	"net/netip"
	"strings"

	"proxy.local/m0/internal/config"
)

func isHostScope(scope string) bool {
	return scope == "global" || scope == "gateway"
}

func captureFilter(c config.Capture) string {
	req, rep := splitCaptureFilters(c)
	return fmt.Sprintf("(%s) or (%s)", rep, req)
}

const (
	globalPublicIPv4 = "((ip.DstAddr >= 0.0.0.1 and ip.DstAddr <= 9.255.255.255) or (ip.DstAddr >= 11.0.0.0 and ip.DstAddr <= 126.255.255.255) or (ip.DstAddr >= 128.0.0.0 and ip.DstAddr <= 169.253.255.255) or (ip.DstAddr >= 169.255.0.0 and ip.DstAddr <= 172.15.255.255) or (ip.DstAddr >= 172.32.0.0 and ip.DstAddr <= 192.167.255.255) or (ip.DstAddr >= 192.169.0.0 and ip.DstAddr <= 223.255.255.255))"
	globalPublicIPv6 = "((ipv6.DstAddr >= ::2 and ipv6.DstAddr <= fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) or (ipv6.DstAddr >= fe00:: and ipv6.DstAddr <= fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff) or (ipv6.DstAddr >= fec0:: and ipv6.DstAddr <= feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff))"
)

func buildTargetAndTransport(c config.Capture) (string, string) {
	hostScope := isHostScope(c.Scope)
	var targets []string
	for _, prefix := range c.CIDRs {
		field := "ip.DstAddr"
		if prefix.Addr().Is6() {
			field = "ipv6.DstAddr"
		}
		last := append([]byte(nil), prefix.Addr().AsSlice()...)
		for bit := prefix.Bits(); bit < prefix.Addr().BitLen(); bit++ {
			last[bit/8] |= 1 << (7 - bit%8)
		}
		end, _ := netip.AddrFromSlice(last)
		targets = append(targets, fmt.Sprintf("(%s >= %s and %s <= %s)", field, prefix.Addr(), field, end))
	}
	if len(targets) == 0 {
		if hostScope {
			if c.IPv4 {
				if c.DNSHijack {
					targets = append(targets, "(ip and (tcp.DstPort == 53 or udp.DstPort == 53 or "+globalPublicIPv4+"))")
				} else {
					targets = append(targets, "(ip and "+globalPublicIPv4+")")
				}
			}
			if c.IPv6 {
				if c.DNSHijack {
					targets = append(targets, "(ipv6 and (tcp.DstPort == 53 or udp.DstPort == 53 or "+globalPublicIPv6+"))")
				} else {
					targets = append(targets, "(ipv6 and "+globalPublicIPv6+")")
				}
			}
		} else {
			if c.IPv4 {
				targets = append(targets, "ip")
			}
			if c.IPv6 {
				targets = append(targets, "ipv6")
			}
		}
	}
	var tcpPorts, udpPorts []string
	for _, port := range c.Ports {
		tcpPorts = append(tcpPorts, fmt.Sprintf("tcp.DstPort == %d", port))
		if c.UDP {
			udpPorts = append(udpPorts, fmt.Sprintf("udp.DstPort == %d", port))
		}
	}
	if len(c.Ports) == 0 && (c.Scope == "application" || hostScope) {
		tcpPorts = append(tcpPorts, fmt.Sprintf("(tcp.DstPort != 53 and tcp.DstPort != %d)", c.Port))
		if c.UDP {
			udpPorts = append(udpPorts, fmt.Sprintf("(udp.DstPort != 53 and udp.DstPort != %d)", c.Port))
		}
	}
	if c.DNSHijack {
		tcpPorts = append(tcpPorts, "tcp.DstPort == 53")
		udpPorts = append(udpPorts, "udp.DstPort == 53")
	}
	transport := "(tcp and (" + strings.Join(tcpPorts, " or ") + "))"
	if len(udpPorts) > 0 {
		transport += " or (udp and (" + strings.Join(udpPorts, " or ") + "))"
	}
	if hostScope {
		transport += " or ipv6"
	}
	return strings.Join(targets, " or "), transport
}

func splitCaptureFilters(c config.Capture) (string, string) {
	targetsExpr, transportExpr := buildTargetAndTransport(c)
	direction := "outbound and loopback"
	reply := "loopback and tcp"
	if c.Scope == "application" || isHostScope(c.Scope) {
		direction = "outbound and !impostor"
		reply = "tcp"
	}
	replyFilter := fmt.Sprintf("%s and %s and tcp.SrcPort == %d", direction, reply, c.Port)
	requestFilter := fmt.Sprintf("%s and (!tcp or tcp.SrcPort != %d) and (%s) and (fragment or %s)",
		direction, c.Port, targetsExpr, transportExpr)
	return requestFilter, replyFilter
}

func appendInterfaceFilter(filter string, ifIdxs []uint32) string {
	if len(ifIdxs) == 0 {
		return filter
	}
	clauses := make([]string, 0, len(ifIdxs))
	for _, idx := range ifIdxs {
		clauses = append(clauses, fmt.Sprintf("ifIdx == %d", idx))
	}
	return filter + " and (" + strings.Join(clauses, " or ") + ")"
}

func forwardCaptureFilter(c config.Capture, ifIdxs []uint32) string {
	targetsExpr, transportExpr := buildTargetAndTransport(c)
	filter := fmt.Sprintf("!impostor and (%s) and (fragment or %s)", targetsExpr, transportExpr)
	return appendInterfaceFilter(filter, ifIdxs)
}

func inboundDNSFilter(c config.Capture, ifIdxs []uint32) string {
	if c.Scope != "gateway" || !c.DNSHijack {
		return ""
	}
	var families []string
	if c.IPv4 {
		families = append(families, "ip")
	}
	if c.IPv6 {
		families = append(families, "ipv6")
	}
	if len(families) == 0 {
		return ""
	}
	filter := fmt.Sprintf("inbound and !impostor and !loopback and (%s) and (tcp.DstPort == 53 or udp.DstPort == 53)",
		strings.Join(families, " or "))
	return appendInterfaceFilter(filter, ifIdxs)
}

func loopbackInjectAddress(ipv6 bool, loopbackIfIdx uint32) [10]uint64 {
	var addr [10]uint64
	addr[1] = (1 << 17) | (1 << 18) // Outbound | Loopback
	if ipv6 {
		addr[1] |= 1 << 20
	}
	addr[2] = uint64(loopbackIfIdx)
	return addr
}

func externalReplyAddress(ipv6 bool) [10]uint64 {
	var addr [10]uint64
	addr[1] = (1 << 17) | (1 << 19) // Outbound | Impostor
	if ipv6 {
		addr[1] |= 1 << 20
	}
	return addr
}

// Preserve the original interface, using the inbound path for non-local peers.
func returnAddress(original [10]uint64) [10]uint64 {
	if original[1]&(1<<18) == 0 {
		original[1] &^= 1 << 17
	}
	return original
}
