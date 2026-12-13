//go:build windows

package windivert

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestCaptureDestinationAndSource(t *testing.T) {
	client := netip.MustParseAddrPort("192.168.1.100:54321")
	target := netip.MustParseAddrPort("150.171.27.11:443")
	alias := netip.MustParseAddrPort("150.171.27.11:10708")

	flow := &tcpFlow{
		key:   flowKey{source: client, target: target},
		alias: alias,
	}
	flow.seen.Store(time.Now().UnixNano())

	cap := &Capture{
		reverse: map[netip.AddrPort]*tcpFlow{
			alias: flow,
		},
	}

	// Create a dummy in-memory TCP pipe or loopback listener to get a *net.TCPConn
	// Wait, conn.RemoteAddr() in Destination and Source is (*net.TCPAddr).AddrPort()
	// Let's test using a net.Pipe or local TCP pair
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("local socket not permitted in sandbox")
	}
	defer l.Close()

	// If local socket works, we can connect; otherwise, we can test flow lookup logic
	connCh := make(chan *net.TCPConn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			connCh <- c.(*net.TCPConn)
		}
	}()

	clientConn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Skip("local socket not permitted in sandbox")
	}
	defer clientConn.Close()

	accepted := <-connCh
	defer accepted.Close()

	// Populate reverse map with accepted.RemoteAddr()
	acceptedPeer := accepted.RemoteAddr().(*net.TCPAddr).AddrPort()
	cap.reverse[acceptedPeer] = flow

	gotTarget, err := cap.Destination(accepted)
	if err != nil {
		t.Fatalf("Destination failed: %v", err)
	}
	if gotTarget != target {
		t.Fatalf("got target %v, want %v", gotTarget, target)
	}

	gotSource, err := cap.Source(accepted)
	if err != nil {
		t.Fatalf("Source failed: %v", err)
	}
	if gotSource != client {
		t.Fatalf("got source %v, want %v (client real address)", gotSource, client)
	}
}

func TestGatewayExternalTCPRedirectAndReply(t *testing.T) {
	client := netip.MustParseAddrPort("192.168.137.50:53000")
	target := netip.MustParseAddrPort("93.184.216.34:443")
	g := &Capture{
		tcp:           make(map[flowKey]*tcpFlow),
		reverse:       make(map[netip.AddrPort]*tcpFlow),
		loopbackIfIdx: 1,
		flowLimit:     16,
	}
	g.config.Scope = "gateway"
	g.config.Port = 15090

	synPkt := make([]byte, 40)
	synPkt[0], synPkt[9], synPkt[32], synPkt[33] = 0x45, 6, 0x50, 0x02 // SYN
	binary.BigEndian.PutUint16(synPkt[2:], uint16(len(synPkt)))
	copy(synPkt[12:16], client.Addr().AsSlice())
	copy(synPkt[16:20], target.Addr().AsSlice())
	binary.BigEndian.PutUint16(synPkt[20:], client.Port())
	binary.BigEndian.PutUint16(synPkt[22:], target.Port())
	binary.BigEndian.PutUint32(synPkt[24:], 1000)

	p, err := parsePacket(synPkt)
	if err != nil {
		t.Fatal(err)
	}
	var addr [10]uint64
	_, rewritten, consumed := g.redirectTCP(p, &addr, true)
	if !rewritten || consumed {
		t.Fatalf("expected external SYN to be redirected, rewritten=%v consumed=%v", rewritten, consumed)
	}
	if addr != loopbackInjectAddress(false, 1) {
		t.Fatalf("unexpected inject address: %#v", addr)
	}
	decoded, err := parsePacket(synPkt)
	if err != nil {
		t.Fatal(err)
	}
	flow := g.tcp[flowKey{client, target}]
	if flow == nil || !flow.external {
		t.Fatalf("expected external tcpFlow recorded: %+v", flow)
	}
	defer flow.reservation.Close()
	if !flow.alias.Addr().IsLoopback() || decoded.source != flow.alias || decoded.target != netip.MustParseAddrPort("127.0.0.1:15090") {
		t.Fatalf("unexpected external SYN rewrite: alias=%v decoded=%+v", flow.alias, decoded)
	}

	// Simulate reply from proxy (:15090) to loopback alias.
	repPkt := make([]byte, 40)
	repPkt[0], repPkt[9], repPkt[32], repPkt[33] = 0x45, 6, 0x50, 0x12 // SYN+ACK
	binary.BigEndian.PutUint16(repPkt[2:], uint16(len(repPkt)))
	copy(repPkt[12:16], netip.MustParseAddr("127.0.0.1").AsSlice())
	copy(repPkt[16:20], flow.alias.Addr().AsSlice())
	binary.BigEndian.PutUint16(repPkt[20:], g.config.Port)
	binary.BigEndian.PutUint16(repPkt[22:], flow.alias.Port())

	rp, err := parsePacket(repPkt)
	if err != nil {
		t.Fatal(err)
	}
	var repAddr [10]uint64
	_, repRewritten, repConsumed := g.redirectTCP(rp, &repAddr, false)
	if !repRewritten || repConsumed {
		t.Fatalf("expected reply rewrite, rewritten=%v consumed=%v", repRewritten, repConsumed)
	}
	if repAddr != externalReplyAddress(false) {
		t.Fatalf("unexpected external reply address: %#v", repAddr)
	}
	decodedRep, err := parsePacket(repPkt)
	if err != nil {
		t.Fatal(err)
	}
	if decodedRep.source != target || decodedRep.target != client {
		t.Fatalf("unexpected reply tuple: %v -> %v", decodedRep.source, decodedRep.target)
	}
}

func TestGatewayExternalSelectionAndDNS53(t *testing.T) {
	g := &Capture{}
	g.config.Scope = "gateway"
	g.config.DNSHijack = true

	// External client querying Windows Mobile Hotspot gateway IP on port 53 must be selected.
	hotspotDNS := packet{
		protocol: 17,
		source:   netip.MustParseAddrPort("192.168.137.50:53000"),
		target:   netip.MustParseAddrPort("192.168.137.1:53"),
	}
	if !g.selectedPacket(hotspotDNS, true) {
		t.Fatal("external DNS 53 query to hotspot gateway IP was rejected")
	}

	// Non-53 private LAN traffic must remain bypassed.
	hotspotSMB := packet{
		protocol: 6,
		source:   netip.MustParseAddrPort("192.168.137.50:53001"),
		target:   netip.MustParseAddrPort("192.168.137.1:445"),
	}
	if g.selectedPacket(hotspotSMB, true) {
		t.Fatal("non-53 private LAN traffic was captured")
	}

	// External public traffic must be selected.
	publicHTTPS := packet{
		protocol: 6,
		source:   netip.MustParseAddrPort("192.168.137.50:53002"),
		target:   netip.MustParseAddrPort("93.184.216.34:443"),
	}
	if !g.selectedPacket(publicHTTPS, true) {
		t.Fatal("external public HTTPS traffic was rejected")
	}
}
