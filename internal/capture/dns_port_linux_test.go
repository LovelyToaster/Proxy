package capture

import (
	"net/netip"
	"testing"

	"proxy.local/m0/internal/config"
)

func TestFindProcNetPort(t *testing.T) {
	udp4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12345 2 00000000 0
   1: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12346 2 00000000 0
   2: 0100007F:9C40 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 12347 2 00000000 0
`
	addr, busy := findProcNetPort(udp4, false, "07", 53)
	if !busy || addr != netip.MustParseAddrPort("0.0.0.0:53") {
		t.Fatalf("got %v busy=%v, want 0.0.0.0:53", addr, busy)
	}

	udp4ClientOnly := `  sl  local_address rem_address   st
   0: 0100007F:9C40 08080808:0035 01
`
	if addr, busy := findProcNetPort(udp4ClientOnly, false, "07", 53); busy {
		t.Fatalf("client connection matched as listener: %v", addr)
	}

	udp4LocalStub := `  sl  local_address rem_address   st
   0: 3500007F:0035 00000000:0000 07
`
	addr, busy = findProcNetPort(udp4LocalStub, false, "07", 53)
	if !busy || addr != netip.MustParseAddrPort("127.0.0.53:53") {
		t.Fatalf("got %v busy=%v, want 127.0.0.53:53", addr, busy)
	}

	tcp6 := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 0A
`
	addr, busy = findProcNetPort(tcp6, true, "0A", 53)
	if !busy || addr != netip.MustParseAddrPort("[::]:53") {
		t.Fatalf("got %v busy=%v, want [::]:53", addr, busy)
	}

	tcp6Loopback := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 0A
`
	addr, busy = findProcNetPort(tcp6Loopback, true, "0A", 53)
	if !busy || addr != netip.MustParseAddrPort("[::1]:53") {
		t.Fatalf("got %v busy=%v, want [::1]:53", addr, busy)
	}

	tcp6Established := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:0035 00000000000000000000000001000000:9C40 01
`
	if addr, busy := findProcNetPort(tcp6Established, true, "0A", 53); busy {
		t.Fatalf("established tcp6 socket matched as listener: %v", addr)
	}
}

func TestCheckDNSHijackPortDisabled(t *testing.T) {
	for _, c := range []config.Capture{
		{Mode: "off", DNSHijack: true, IPv4: true, IPv6: true},
		{Mode: "gateway", Scope: "gateway", DNSHijack: false, IPv4: true, IPv6: true},
	} {
		if err := CheckDNSHijackPort(c); err != nil {
			t.Fatalf("unexpected error for %+v: %v", c, err)
		}
	}
}
