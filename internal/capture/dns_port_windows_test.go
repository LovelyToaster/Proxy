package capture

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"proxy.local/m0/internal/config"
)

func TestFindWindowsUDPPorts(t *testing.T) {
	// IPv4 UDP row: 4-byte count + 12-byte row (addr, port, pid)
	v4 := make([]byte, 4+12)
	binary.LittleEndian.PutUint32(v4[:4], 1)
	copy(v4[4:8], []byte{127, 0, 0, 1})
	binary.BigEndian.PutUint16(v4[8:10], 53)
	binary.LittleEndian.PutUint32(v4[12:16], 4321)

	addr, pid, busy := findWindowsUDPPort(v4, false, 53)
	if !busy || pid != 4321 || addr != netip.MustParseAddrPort("127.0.0.1:53") {
		t.Fatalf("got addr=%v pid=%d busy=%v", addr, pid, busy)
	}
	if _, _, busy := findWindowsUDPPort(v4, false, 5353); busy {
		t.Fatal("matched wrong UDP port")
	}

	// IPv6 UDP row: 4-byte count + 28-byte row (16 addr, 4 scope, 4 port, 4 pid)
	v6 := make([]byte, 4+28)
	binary.LittleEndian.PutUint32(v6[:4], 1)
	v6[4+15] = 1
	binary.BigEndian.PutUint16(v6[4+20:4+22], 53)
	binary.LittleEndian.PutUint32(v6[4+24:4+28], 9876)

	addr, pid, busy = findWindowsUDPPort(v6, true, 53)
	if !busy || pid != 9876 || addr != netip.MustParseAddrPort("[::1]:53") {
		t.Fatalf("got addr=%v pid=%d busy=%v", addr, pid, busy)
	}
}

func TestFindWindowsTCPListenerPorts(t *testing.T) {
	// IPv4 TCP row: 4-byte count + 24-byte row (state, localAddr, localPort, remoteAddr, remotePort, pid)
	v4 := make([]byte, 4+24)
	binary.LittleEndian.PutUint32(v4[:4], 1)
	binary.LittleEndian.PutUint32(v4[4:8], 2) // MIB_TCP_STATE_LISTEN
	copy(v4[8:12], []byte{0, 0, 0, 0})
	binary.BigEndian.PutUint16(v4[12:14], 53)
	binary.LittleEndian.PutUint32(v4[24:28], 2222)

	addr, pid, busy := findWindowsTCPListenerPort(v4, false, 53)
	if !busy || pid != 2222 || addr != netip.MustParseAddrPort("0.0.0.0:53") {
		t.Fatalf("got addr=%v pid=%d busy=%v", addr, pid, busy)
	}

	// Non-listening state (ESTABLISHED=5) should be ignored.
	binary.LittleEndian.PutUint32(v4[4:8], 5)
	if _, _, busy := findWindowsTCPListenerPort(v4, false, 53); busy {
		t.Fatal("matched non-listening TCPv4 entry")
	}

	// IPv6 TCP row: 4-byte count + 56-byte row
	v6 := make([]byte, 4+56)
	binary.LittleEndian.PutUint32(v6[:4], 1)
	binary.BigEndian.PutUint16(v6[4+20:4+22], 53)
	binary.LittleEndian.PutUint32(v6[4+48:4+52], 2) // MIB_TCP_STATE_LISTEN
	binary.LittleEndian.PutUint32(v6[4+52:4+56], 3333)

	addr, pid, busy = findWindowsTCPListenerPort(v6, true, 53)
	if !busy || pid != 3333 || addr != netip.MustParseAddrPort("[::]:53") {
		t.Fatalf("got addr=%v pid=%d busy=%v", addr, pid, busy)
	}
}

func TestCheckDNSHijackPortDisabled(t *testing.T) {
	for _, c := range []config.Capture{
		{Mode: "off", DNSHijack: true, IPv4: true, IPv6: true},
		{Mode: "windivert", Scope: "global", DNSHijack: false, IPv4: true, IPv6: true},
	} {
		if err := CheckDNSHijackPort(c); err != nil {
			t.Fatalf("unexpected error for %+v: %v", c, err)
		}
	}
}

func TestValidateWindowsPortBindingsSharedAccess(t *testing.T) {
	ics := windowsPortBinding{addr: netip.MustParseAddrPort("192.168.137.1:53"), pid: 4444}
	other := windowsPortBinding{addr: netip.MustParseAddrPort("0.0.0.0:53"), pid: 5555}

	// Gateway scope exempts SharedAccess PID.
	if err := validateWindowsPortBindings("gateway", "udp4", 53, []windowsPortBinding{ics}, 4444); err != nil {
		t.Fatalf("gateway scope rejected SharedAccess ICS binding: %v", err)
	}
	// Gateway scope still rejects third-party DNS listener even if SharedAccess is also present.
	if err := validateWindowsPortBindings("gateway", "udp4", 53, []windowsPortBinding{ics, other}, 4444); err == nil {
		t.Fatal("gateway scope accepted non-SharedAccess port 53 listener")
	}
	// Global scope does not exempt SharedAccess.
	if err := validateWindowsPortBindings("global", "udp4", 53, []windowsPortBinding{ics}, 4444); err == nil {
		t.Fatal("global scope unexpectedly exempted SharedAccess")
	}
}
