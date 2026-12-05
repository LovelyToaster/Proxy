package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"proxy.local/m0/internal/config"
)

// CheckDNSHijackPort ensures no local listener already occupies port 53 before
// DNS hijack rules redirect traffic that requires transparent port-53 replies.
func CheckDNSHijackPort(c config.Capture) error {
	if c.Mode == "off" || !c.DNSHijack {
		return nil
	}
	return checkProcNetDNSPort(c, 53)
}

func checkProcNetDNSPort(c config.Capture, port uint16) error {
	type probe struct {
		enabled bool
		proto   string
		path    string
		ipv6    bool
		state   string
	}
	probes := []probe{
		{enabled: c.IPv4, proto: "udp4", path: "/proc/net/udp", ipv6: false, state: "07"},
		{enabled: c.IPv4, proto: "tcp4", path: "/proc/net/tcp", ipv6: false, state: "0A"},
		{enabled: c.IPv6, proto: "udp6", path: "/proc/net/udp6", ipv6: true, state: "07"},
		{enabled: c.IPv6, proto: "tcp6", path: "/proc/net/tcp6", ipv6: true, state: "0A"},
	}
	for _, p := range probes {
		if !p.enabled {
			continue
		}
		data, err := os.ReadFile(p.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("check DNS port %d (%s): %w", port, p.proto, err)
		}
		if addr, busy := findProcNetPort(string(data), p.ipv6, p.state, port); busy {
			return fmt.Errorf("DNS hijack cannot start: port %d is already in use (%s %s); stop the conflicting DNS service (e.g. dnsmasq/systemd-resolved) or disable dns.hijack", port, p.proto, addr)
		}
	}
	return nil
}

func findProcNetPort(content string, ipv6 bool, wantState string, port uint16) (netip.AddrPort, bool) {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if !strings.EqualFold(fields[3], wantState) {
			continue
		}
		addrPort, ok := parseProcNetAddrPort(fields[1], ipv6)
		if !ok || addrPort.Port() != port {
			continue
		}
		return addrPort, true
	}
	return netip.AddrPort{}, false
}

func parseProcNetAddrPort(field string, ipv6 bool) (netip.AddrPort, bool) {
	addrHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	p, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	if !ipv6 {
		if len(addrHex) != 8 {
			return netip.AddrPort{}, false
		}
		v, err := strconv.ParseUint(addrHex, 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(v))
		return netip.AddrPortFrom(netip.AddrFrom4(b), uint16(p)), true
	}
	if len(addrHex) != 32 {
		return netip.AddrPort{}, false
	}
	var b [16]byte
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(addrHex[i*8:(i+1)*8], 16, 32)
		if err != nil {
			return netip.AddrPort{}, false
		}
		binary.NativeEndian.PutUint32(b[i*4:(i+1)*4], uint32(v))
	}
	return netip.AddrPortFrom(netip.AddrFrom16(b), uint16(p)), true
}
