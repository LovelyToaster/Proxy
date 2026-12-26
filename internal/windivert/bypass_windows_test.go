package windivert

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"proxy.local/m0/internal/outbound"
)

func TestUpstreamCandidatesOwnerRefresh(t *testing.T) {
	v4 := netip.MustParseAddrPort("127.0.0.1:7891")
	v6 := netip.MustParseAddrPort("[::1]:7891")
	self := uint32(101)
	g := Capture{upstreamCandidates: upstreamBypass{upstreams: []outbound.LocalUpstream{{Name: "dual", Endpoints: []netip.AddrPort{v4, v6}}}}}
	owners := map[netip.AddrPort]uint32{v4: 200}
	uncertain := netip.AddrPort{}
	lookup := func(p packet) (uint32, bool) {
		if p.protocol != 6 {
			t.Fatalf("unexpected lookup: %v", p)
		}
		return owners[p.source], p.source != uncertain
	}
	check := func(want ...uint32) {
		t.Helper()
		if err := g.refreshUpstreamOwners(lookup, self); err != nil {
			t.Fatal(err)
		}
		if got := g.upstreamPIDs.Load(); got == nil || len(*got) != len(want) {
			t.Fatalf("owners = %v, want %v", got, want)
		}
		for _, pid := range want {
			if g.selectedPID(packet{}, pid) {
				t.Fatalf("upstream PID %d would be captured", pid)
			}
		}
	}
	check(200)
	owners[v6] = 200
	check(200)
	owners[v6] = 300
	check(200, 300)
	delete(owners, v4)
	owners[v6] = 301
	check(301)
	if !g.selectedPID(packet{}, 300) || !g.selectedPID(packet{}, 200) {
		t.Fatal("old listener PID still exempt after refresh")
	}
	uncertain = v4
	if err := g.refreshUpstreamOwners(lookup, self); !errors.Is(err, ErrUpstreamUnavailable) {
		t.Fatalf("ambiguous IPv4 listener accepted alongside IPv6: %v", err)
	}
	uncertain = netip.AddrPort{}
	owners[v4] = self
	if err := g.refreshUpstreamOwners(lookup, self); err == nil || errors.Is(err, ErrUpstreamUnavailable) {
		t.Fatalf("self-listener accepted or retried: %v", err)
	}
}

func TestUpstreamCandidatesNativeListener(t *testing.T) {
	self := windows.GetCurrentProcessId()
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		endpoint := listener.Addr().(*net.TCPAddr).AddrPort()
		p := packet{source: endpoint, protocol: 6}
		if pid, valid := lookupEndpointPID(p); !valid || pid != self {
			listener.Close()
			t.Fatalf("owner of %s = %d, valid %t, want %d", endpoint, pid, valid, self)
		}
		listener.Close()
		if pid, valid := lookupEndpointPID(p); !valid || pid != 0 {
			t.Fatalf("owner after listener closed = %d, valid %t", pid, valid)
		}
	}
	listener, err := net.Listen("tcp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dual := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), listener.Addr().(*net.TCPAddr).AddrPort().Port())
	conn, err := net.DialTimeout("tcp4", dual.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if pid, valid := lookupEndpointPID(packet{source: dual, protocol: 6}); !valid || pid != self {
		t.Fatalf("owner of IPv4 candidate for dual-stack wildcard = %d, valid %t, want %d", pid, valid, self)
	}
}
