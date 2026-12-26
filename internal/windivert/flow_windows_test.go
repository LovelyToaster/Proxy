//go:build windows

package windivert

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/monotime"
)

func acceptTestTCP(t *testing.T) *net.TCPConn {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	accepted, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accepted.Close() })
	return accepted
}

func TestTCPFlowLifetimeAccepted(t *testing.T) {
	accepted := acceptTestTCP(t)
	reservation, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Close()
	client := netip.MustParseAddrPort("192.0.2.1:54321")
	target := netip.MustParseAddrPort("198.51.100.1:443")
	alias := accepted.RemoteAddr().(*net.TCPAddr).AddrPort()
	flow := &tcpFlow{key: flowKey{client, target}, alias: alias, reservation: reservation, external: true}
	g := Capture{tcp: map[flowKey]*tcpFlow{flow.key: flow}, reverse: map[netip.AddrPort]*tcpFlow{alias: flow}}
	g.config.Port = 15090

	gotTarget, gotSource, release, err := g.AcquireTCP(accepted)
	if err != nil || gotTarget != target || gotSource != client || release == nil {
		t.Fatalf("acquire target=%v source=%v release=%t err=%v", gotTarget, gotSource, release != nil, err)
	}
	defer release()
	if _, _, _, err := g.AcquireTCP(accepted); err == nil {
		t.Fatal("second accept acquired an already held mapping")
	}
	now := time.Now()
	flow.seen.Touch(monotime.Tick(now.Add(-301*time.Second)), 0)
	g.reapFlows(now)
	if g.tcp[flow.key] != flow || g.reverse[alias] != flow {
		t.Fatal("idle mapping disappeared while the connection held it")
	}

	for _, packet := range []struct {
		source, target netip.AddrPort
	}{
		{client, target},
		{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), g.config.Port), alias},
	} {
		p := tcpTestPacket(t, packet.source, packet.target, 0x10, 1)
		var address [10]uint64
		if _, rewritten, consumed := g.redirectTCP(p, &address, true); !rewritten || consumed {
			t.Fatalf("traffic %s -> %s was lost after inactivity", packet.source, packet.target)
		}
	}
	release()
	g.reapFlows(time.Now().Add(301 * time.Second))
	if len(g.tcp) != 0 || len(g.reverse) != 0 {
		t.Fatal("released mapping was not reaped")
	}
	if err := reservation.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("reservation was still open: %v", err)
	}
}

func TestTCPFlowReleaseTerminalPackets(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:54001")
	b := netip.MustParseAddrPort("192.0.2.1:54002")
	c := netip.MustParseAddrPort("192.0.2.1:54003")
	target := netip.MustParseAddrPort("198.51.100.1:443")
	proxy := netip.MustParseAddrPort("127.0.0.1:15090")
	g := Capture{tcp: make(map[flowKey]*tcpFlow), reverse: make(map[netip.AddrPort]*tcpFlow), flowLimit: 2}
	g.config.Scope, g.config.Port = "gateway", proxy.Port()
	defer func() {
		for _, f := range g.tcp {
			g.removeTCPFlowLocked(f)
		}
	}()
	in := func(src, dst netip.AddrPort, flags byte, wantRewritten, wantConsumed bool) {
		t.Helper()
		p := tcpTestPacket(t, src, dst, flags, 1)
		var addr [10]uint64
		if _, rewritten, consumed := g.redirectTCP(p, &addr, true); rewritten != wantRewritten || consumed != wantConsumed {
			t.Fatalf("%s -> %s flags %#x: rewritten=%t consumed=%t", src, dst, flags, rewritten, consumed)
		}
	}
	in(a, target, tcpFlagSYN, true, false)
	in(b, target, tcpFlagSYN, true, false)
	first, second := g.tcp[flowKey{a, target}], g.tcp[flowKey{b, target}]
	in(a, target, tcpFlagFIN|tcpFlagACK, true, false)
	g.reapFlows(time.Now().Add(tcpFlowDrain))
	if !first.retireAt.IsZero() || len(g.tcp) != 2 {
		t.Fatal("one-sided FIN retired a half-closed connection")
	}
	in(proxy, first.alias, tcpFlagACK, true, false)
	in(proxy, first.alias, tcpFlagFIN|tcpFlagACK, true, false)
	in(b, target, tcpFlagRST, true, false)
	if first.retireAt.IsZero() || second.retireAt.IsZero() {
		t.Fatal("both FINs and RST must start draining their mappings")
	}
	deadline := second.retireAt
	in(b, target, tcpFlagRST, true, false)
	if deadline != second.retireAt {
		t.Fatal("repeated RST extended the drain period")
	}
	in(a, target, tcpFlagACK, true, false)
	in(c, target, tcpFlagSYN, false, true)
	g.reapFlows(first.retireAt.Add(-time.Nanosecond))
	if len(g.tcp) != 2 || len(g.reverse) != 2 {
		t.Fatal("mapping disappeared before its drain deadline")
	}
	g.reapFlows(deadline)
	if len(g.tcp) != 0 || len(g.reverse) != 0 {
		t.Fatal("terminated mappings occupied capacity beyond their drain deadline")
	}
	for _, f := range []*tcpFlow{first, second} {
		if err := f.reservation.Close(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("reservation remained open: %v", err)
		}
	}
	in(c, target, tcpFlagSYN, true, false)
}

func TestTCPFlowReleaseTupleReuse(t *testing.T) {
	accepted := acceptTestTCP(t)
	alias := accepted.RemoteAddr().(*net.TCPAddr).AddrPort()
	key := flowKey{netip.MustParseAddrPort("192.0.2.1:54001"), netip.MustParseAddrPort("198.51.100.1:443")}
	reservation, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Close()
	previous := &tcpFlow{key: key, alias: alias, sequence: 1, reservation: reservation}
	g := Capture{tcp: map[flowKey]*tcpFlow{key: previous}, reverse: map[netip.AddrPort]*tcpFlow{alias: previous}, flowLimit: 1}
	g.config.Scope, g.config.Port = "gateway", 15090
	defer func() {
		for _, f := range g.tcp {
			g.removeTCPFlowLocked(f)
		}
	}()
	_, _, release, err := g.AcquireTCP(accepted)
	if err != nil {
		t.Fatal(err)
	}
	p := tcpTestPacket(t, key.source, key.target, tcpFlagSYN, 2)
	var addr [10]uint64
	if _, rewritten, consumed := g.redirectTCP(p, &addr, true); !rewritten || consumed {
		t.Fatal("new SYN did not replace the old mapping")
	}
	current := g.tcp[key]
	if current == nil || current == previous {
		t.Fatal("reused tuple retained the old mapping identity")
	}
	release()
	g.removeTCPFlowLocked(previous)
	g.reapFlows(time.Now().Add(tcpFlowDrain))
	if g.tcp[key] != current || g.reverse[current.alias] != current || !current.retireAt.IsZero() {
		t.Fatal("old flow release interfered with the replacement")
	}
}

func TestUDPTokenLifetime(t *testing.T) {
	for _, idle := range []time.Duration{10 * time.Second, time.Minute, 10 * time.Minute} {
		t.Run(idle.String(), func(t *testing.T) {
			now := time.Now()
			source := netip.MustParseAddrPort("192.0.2.1:53000")
			cookie := udpTokenSequence.Add(1)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			flow := &udpFlow{source: source, cookie: cookie, seen: monotime.Tick(now)}
			g := Capture{
				udp: map[netip.AddrPort]*udpFlow{source: flow}, tokens: map[uint64]*udpFlow{cookie: flow},
				udpContext: ctx, flowLimit: 2, packets: make(chan datagram, 1),
			}
			token := tokenPeer(cookie)
			lease, first, err := g.AcquireUDP(token)
			if err != nil || lease != ctx {
				t.Fatalf("acquire first token: %v", err)
			}
			_, second, err := g.AcquireUDP(token)
			if err != nil {
				t.Fatal(err)
			}
			first()
			first()
			if flow.holders != 1 {
				t.Fatalf("shared token has %d holders, want 1", flow.holders)
			}
			if idle <= time.Minute {
				g.reapFlows(now.Add(idle))
				second()
			}
			g.reapFlows(now.Add(61 * time.Second))
			if idle > time.Minute {
				g.mu.Lock()
				got, err := g.udpFlowLocked(token)
				g.mu.Unlock()
				if err != nil || got != flow {
					t.Fatalf("delayed reply lookup after 61 s: %v", err)
				}
				second()
				g.reapFlows(now.Add(idle))
			}
			if flow.holders != 0 || len(g.tokens) != 0 || len(g.udp) != 0 {
				t.Fatal("expired token or holder survived after the last release")
			}
			if err := g.ReplyPacketFrom(token, netip.AddrPort{}, []byte("late")); err == nil {
				t.Fatal("expired token accepted a delayed response")
			}
			p := tcpTestPacket(t, source, netip.MustParseAddrPort("198.51.100.1:123"), tcpFlagACK, 1)
			p.data[9] = 17
			binary.BigEndian.PutUint16(p.data[2:], 28)
			binary.BigEndian.PutUint16(p.data[24:], 8)
			p, err = parsePacket(p.data[:28])
			if err != nil {
				t.Fatal(err)
			}
			g.queueUDP(p, [10]uint64{}, true)
			received := <-g.packets
			defer received.buf.Release()
			if received.peer == token || g.udp[source] == flow {
				t.Fatal("new datagram reused an expired token")
			}
			cancel()
			if lease.Err() == nil {
				t.Fatal("backend cancellation was not visible to its holders")
			}
		})
	}
}

func TestClockJumpCaptureActivityExpiry(t *testing.T) {
	reservation, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer reservation.Close()
	now := time.Now()
	source := netip.MustParseAddrPort("192.0.2.1:53000")
	key := flowKey{source, netip.MustParseAddrPort("198.51.100.1:443")}
	alias := reservation.Addr().(*net.TCPAddr).AddrPort()
	tcp := &tcpFlow{key: key, alias: alias, reservation: reservation}
	tcp.touch(now)
	udp := &udpFlow{source: source, cookie: 1, seen: monotime.Tick(now)}
	g := Capture{
		tcp: map[flowKey]*tcpFlow{key: tcp}, reverse: map[netip.AddrPort]*tcpFlow{alias: tcp},
		udp: map[netip.AddrPort]*udpFlow{source: udp}, tokens: map[uint64]*udpFlow{1: udp},
	}
	g.reapFlows(now.Add(59 * time.Second))
	if len(g.udp) != 1 || len(g.tcp) != 1 {
		t.Fatal("activity reaped before either deadline")
	}
	g.reapFlows(now.Add(61 * time.Second))
	if len(g.udp) != 0 || len(g.tokens) != 0 || len(g.tcp) != 1 {
		t.Fatal("only the idle UDP token should have expired")
	}
	tcp.touch(now.Add(4 * time.Minute))
	tcp.touch(now.Add(time.Minute))
	g.reapFlows(now.Add(301 * time.Second))
	if len(g.tcp) != 1 {
		t.Fatal("an older activity sample replaced the current TCP activity")
	}
	g.reapFlows(now.Add(541 * time.Second))
	if len(g.tcp) != 0 || len(g.reverse) != 0 {
		t.Fatal("truly idle TCP mapping survived")
	}
}

func TestRecoveryDiagnosticsWinDivertFlowSummary(t *testing.T) {
	previous := logging.Status().Current
	_, _ = logging.SetTemporaryLevel("debug")
	defer func() { _, _ = logging.SetTemporaryLevel(previous) }()
	start := logbuffer.Default.Read(0).Next
	var g Capture
	g.config.Scope, g.config.Port = "gateway", 15090
	source, target := netip.MustParseAddrPort("192.0.2.1:51000"), netip.MustParseAddrPort("198.51.100.1:443")
	for range 2 {
		p := tcpTestPacket(t, source, target, tcpFlagSYN, 1)
		var address [10]uint64
		if _, rewritten, consumed := g.redirectTCP(p, &address, true); rewritten || !consumed {
			t.Fatal("full table accepted a new TCP mapping")
		}
	}
	g.queueUDP(packet{source: source, target: target}, [10]uint64{}, true)
	if _, _, err := g.AcquireUDP(tokenPeer(17)); err == nil {
		t.Fatal("expired token accepted")
	}
	g.reportFlowSweep(g.reapFlows(time.Now()))
	g.reportFlowSweep(g.reapFlows(time.Now()))
	entries := logbuffer.Default.Read(start).Entries
	if len(entries) != 1 || entries[0].Level != "debug" || !strings.Contains(entries[0].Text, "tcp_table_full=2 udp_table_full=1 expired_udp_token=1") {
		t.Fatalf("expected one aggregate mapping diagnostic, got %v", entries)
	}
	if strings.Contains(entries[0].Text, source.String()) || strings.Contains(entries[0].Text, target.String()) {
		t.Fatalf("diagnostic exposed connection addresses: %s", entries[0].Text)
	}
}

func tcpTestPacket(t *testing.T, source, target netip.AddrPort, flags byte, sequence uint32) packet {
	t.Helper()
	raw := make([]byte, 40)
	raw[0], raw[9], raw[32], raw[33] = 0x45, 6, 0x50, flags
	binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)))
	copy(raw[12:16], source.Addr().AsSlice())
	copy(raw[16:20], target.Addr().AsSlice())
	binary.BigEndian.PutUint16(raw[20:], source.Port())
	binary.BigEndian.PutUint16(raw[22:], target.Port())
	binary.BigEndian.PutUint32(raw[24:], sequence)
	p, err := parsePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p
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
