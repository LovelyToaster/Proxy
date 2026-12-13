package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/logging"
)

var (
	dnsPortIPHelper = windows.NewLazySystemDLL("iphlpapi.dll")
	dnsPortTCPTable = dnsPortIPHelper.NewProc("GetExtendedTcpTable")
	dnsPortUDPTable = dnsPortIPHelper.NewProc("GetExtendedUdpTable")
)

type windowsPortBinding struct {
	addr netip.AddrPort
	pid  uint32
}

// CheckDNSHijackPort ensures no local listener already occupies port 53 before
// DNS hijack rules redirect traffic to the built-in DNS engine.
func CheckDNSHijackPort(c config.Capture) error {
	if c.Mode == "off" || !c.DNSHijack {
		return nil
	}
	return checkWindowsDNSPort(c, 53)
}

func checkWindowsDNSPort(c config.Capture, port uint16) error {
	var exemptPID uint32
	if c.Scope == "gateway" {
		exemptPID = sharedAccessServicePID()
	}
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
		var bindings []windowsPortBinding
		if p.tcp {
			bindings = findWindowsTCPListenerPorts(data, p.family == windows.AF_INET6, port)
		} else {
			bindings = findWindowsUDPPorts(data, p.family == windows.AF_INET6, port)
		}
		if err := validateWindowsPortBindings(c.Scope, p.proto, port, bindings, exemptPID); err != nil {
			return err
		}
	}
	return nil
}

func validateWindowsPortBindings(scope, proto string, port uint16, bindings []windowsPortBinding, exemptPID uint32) error {
	for _, b := range bindings {
		if scope == "gateway" && exemptPID != 0 && b.pid == exemptPID {
			logging.Infof("检测到 Windows 移动热点/ICS (SharedAccess, pid %d) 监听 %s %s，网关模式下将由 WinDivert 透明接管", b.pid, proto, b.addr)
			continue
		}
		return fmt.Errorf("DNS hijack cannot start: port %d is already in use (%s %s, pid %d); stop the conflicting DNS service or disable dns.hijack", port, proto, b.addr, b.pid)
	}
	return nil
}

func sharedAccessServicePID() uint32 {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0
	}
	defer windows.CloseServiceHandle(scm)
	name, err := windows.UTF16PtrFromString("SharedAccess")
	if err != nil {
		return 0
	}
	service, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0
	}
	defer windows.CloseServiceHandle(service)
	var status windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service, windows.SC_STATUS_PROCESS_INFO, (*byte)(unsafe.Pointer(&status)), uint32(unsafe.Sizeof(status)), &needed); err != nil {
		return 0
	}
	if status.CurrentState != windows.SERVICE_RUNNING {
		return 0
	}
	return status.ProcessId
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
	bindings := findWindowsUDPPorts(data, ipv6, port)
	if len(bindings) == 0 {
		return netip.AddrPort{}, 0, false
	}
	return bindings[0].addr, bindings[0].pid, true
}

func findWindowsUDPPorts(data []byte, ipv6 bool, port uint16) []windowsPortBinding {
	rowSize, addrOff, portOff, pidOff := 12, 0, 4, 8
	if ipv6 {
		rowSize, addrOff, portOff, pidOff = 28, 0, 20, 24
	}
	if len(data) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(data[:4])
	if uint64(count)*uint64(rowSize)+4 > uint64(len(data)) {
		return nil
	}
	var result []windowsPortBinding
	for i := 0; i < int(count); i++ {
		row := data[4+i*rowSize : 4+(i+1)*rowSize]
		if binary.BigEndian.Uint16(row[portOff:portOff+2]) != port {
			continue
		}
		addr := decodeWindowsTableAddr(row[addrOff:], ipv6)
		pid := binary.LittleEndian.Uint32(row[pidOff : pidOff+4])
		result = append(result, windowsPortBinding{addr: netip.AddrPortFrom(addr, port), pid: pid})
	}
	return result
}

func findWindowsTCPListenerPort(data []byte, ipv6 bool, port uint16) (netip.AddrPort, uint32, bool) {
	bindings := findWindowsTCPListenerPorts(data, ipv6, port)
	if len(bindings) == 0 {
		return netip.AddrPort{}, 0, false
	}
	return bindings[0].addr, bindings[0].pid, true
}

func findWindowsTCPListenerPorts(data []byte, ipv6 bool, port uint16) []windowsPortBinding {
	rowSize, stateOff, addrOff, portOff, remoteAddrOff, remotePortOff, pidOff := 24, 0, 4, 8, 12, 16, 20
	if ipv6 {
		rowSize, addrOff, portOff, remoteAddrOff, remotePortOff, stateOff, pidOff = 56, 0, 20, 24, 44, 48, 52
	}
	if len(data) < 4 {
		return nil
	}
	count := binary.LittleEndian.Uint32(data[:4])
	if uint64(count)*uint64(rowSize)+4 > uint64(len(data)) {
		return nil
	}
	var result []windowsPortBinding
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
		result = append(result, windowsPortBinding{addr: netip.AddrPortFrom(addr, port), pid: pid})
	}
	return result
}

func decodeWindowsTableAddr(data []byte, ipv6 bool) netip.Addr {
	if ipv6 {
		return netip.AddrFrom16([16]byte(data[:16]))
	}
	return netip.AddrFrom4([4]byte(data[:4]))
}
