package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"proxy.local/m0/internal/config"
)

var (
	dnsPortIPHelper = windows.NewLazySystemDLL("iphlpapi.dll")
	dnsPortTCPTable = dnsPortIPHelper.NewProc("GetExtendedTcpTable")
	dnsPortUDPTable = dnsPortIPHelper.NewProc("GetExtendedUdpTable")
)

// CheckDNSHijackPort ensures no local listener already occupies port 53 before
// DNS hijack rules redirect traffic to the built-in DNS engine.
func CheckDNSHijackPort(c config.Capture) error {
	if c.Mode == "off" || !c.DNSHijack {
		return nil
	}
	return checkWindowsDNSPort(c, 53)
}

func checkWindowsDNSPort(c config.Capture, port uint16) error {
	type probe struct {
		enabled bool
		proto   string
		family  uintptr
		tcp     bool
	}
	probes := []probe{
		{enabled: c.IPv4, proto: "udp4", family: windows.AF_INET, tcp: false},
		{enabled: c.IPv4, proto: "tcp4", family: windows.AF_INET, tcp: true},
		{enabled: c.IPv6, proto: "udp6", family: windows.AF_INET6, tcp: false},
		{enabled: c.IPv6, proto: "tcp6", family: windows.AF_INET6, tcp: true},
	}
	for _, p := range probes {
		if !p.enabled {
			continue
		}
		data, err := readWindowsSocketTable(p.family, p.tcp)
		if err != nil {
			return fmt.Errorf("check DNS port %d (%s): %w", port, p.proto, err)
		}
		var (
			addr netip.AddrPort
			pid  uint32
			busy bool
		)
		if p.tcp {
			addr, pid, busy = findWindowsTCPListenerPort(data, p.family == windows.AF_INET6, port)
		} else {
			addr, pid, busy = findWindowsUDPPort(data, p.family == windows.AF_INET6, port)
		}
		if busy {
			return fmt.Errorf("DNS hijack cannot start: port %d is already in use (%s %s, pid %d); stop the conflicting DNS service or disable dns.hijack", port, p.proto, addr, pid)
		}
	}
	return nil
}

func readWindowsSocketTable(family uintptr, tcp bool) ([]byte, error) {
	proc := dnsPortUDPTable
	class := uintptr(1) // UDP_TABLE_OWNER_PID
	if tcp {
		proc = dnsPortTCPTable
		class = 3 // TCP_TABLE_OWNER_PID_LISTENER
	}
	var size uint32 = 32 << 10
	for attempt := 0; attempt < 3; attempt++ {
		if size < 4 {
			size = 4
		}
		if size > 8<<20 {
			return nil, fmt.Errorf("socket table too large (%d bytes)", size)
		}
		buf := make([]byte, size)
		result, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, class, 0)
		if result == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			continue
		}
		if result != 0 {
			return nil, windows.Errno(result)
		}
		if size < 4 || size > uint32(len(buf)) {
			return nil, fmt.Errorf("invalid socket table size %d", size)
		}
		return buf[:size], nil
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

func findWindowsUDPPort(data []byte, ipv6 bool, port uint16) (netip.AddrPort, uint32, bool) {
	rowSize, addrOff, portOff, pidOff := 12, 0, 4, 8
	if ipv6 {
		rowSize, addrOff, portOff, pidOff = 28, 0, 20, 24
	}
	if len(data) < 4 {
		return netip.AddrPort{}, 0, false
	}
	count := binary.LittleEndian.Uint32(data[:4])
	if uint64(count)*uint64(rowSize)+4 > uint64(len(data)) {
		return netip.AddrPort{}, 0, false
	}
	for i := 0; i < int(count); i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		if binary.BigEndian.Uint16(row[portOff:portOff+2]) != port {
			continue
		}
		addr := decodeWindowsTableAddr(row[addrOff:], ipv6)
		pid := binary.LittleEndian.Uint32(row[pidOff : pidOff+4])
		return netip.AddrPortFrom(addr, port), pid, true
	}
	return netip.AddrPort{}, 0, false
}

func findWindowsTCPListenerPort(data []byte, ipv6 bool, port uint16) (netip.AddrPort, uint32, bool) {
	rowSize, stateOff, addrOff, portOff, remoteAddrOff, remotePortOff, pidOff := 24, 0, 4, 8, 12, 16, 20
	if ipv6 {
		rowSize, addrOff, portOff, remoteAddrOff, remotePortOff, stateOff, pidOff = 56, 0, 20, 24, 44, 48, 52
	}
	if len(data) < 4 {
		return netip.AddrPort{}, 0, false
	}
	count := binary.LittleEndian.Uint32(data[:4])
	if uint64(count)*uint64(rowSize)+4 > uint64(len(data)) {
		return netip.AddrPort{}, 0, false
	}
	for i := 0; i < int(count); i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		if binary.BigEndian.Uint16(row[portOff:portOff+2]) != port {
			continue
		}
		state := binary.LittleEndian.Uint32(row[stateOff : stateOff+4])
		if state != 2 && !(state == 0 && binary.BigEndian.Uint16(row[remotePortOff:remotePortOff+2]) == 0 && decodeWindowsTableAddr(row[remoteAddrOff:], ipv6).IsUnspecified()) {
			continue
		}
		addr := decodeWindowsTableAddr(row[addrOff:], ipv6)
		pid := binary.LittleEndian.Uint32(row[pidOff : pidOff+4])
		return netip.AddrPortFrom(addr, port), pid, true
	}
	return netip.AddrPort{}, 0, false
}

func decodeWindowsTableAddr(data []byte, ipv6 bool) netip.Addr {
	if ipv6 {
		return netip.AddrFrom16([16]byte(data[:16]))
	}
	return netip.AddrFrom4([4]byte(data[:4]))
}
