package session

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/packetbuf"
)

func TestQUICThroughUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	tlsFixture := httptest.NewTLSServer(nil)
	cert := tlsFixture.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(tlsFixture.Certificate())
	tlsFixture.Close()
	const alpn = "proxy-m2-test"
	server, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{alpn}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	finished := make(chan error, 1)
	go func() {
		connection, err := server.Accept(ctx)
		if err != nil {
			finished <- err
			return
		}
		stream, err := connection.AcceptStream(ctx)
		if err != nil {
			finished <- err
			return
		}
		packet, err := io.ReadAll(stream)
		if err == nil {
			_, err = stream.Write(packet)
		}
		stream.Close()
		finished <- err
	}()

	listener, err := capture.ListenExplicitUDP(netip.MustParseAddrPort("127.0.0.1:0"), server.Addr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	manager := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{Name: "direct", Outbound: config.Outbound{Type: "direct"},
			Network: config.Network{MaxUDPSessions: 4, ConnectTimeout: time.Second, UDPTimeout: time.Second}}, nil
	})
	stopped := make(chan struct{})
	go func() { defer close(stopped); manager.Serve(listener, nil) }()
	defer func() { listener.Close(); <-stopped; manager.Close() }()
	conn, err := quic.DialAddr(ctx, listener.LocalAddr().String(), &tls.Config{RootCAs: roots, NextProtos: []string{alpn}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "done")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(stream, "QUIC through Proxy"); err != nil {
		t.Fatal(err)
	}
	stream.Close()
	response, err := io.ReadAll(stream)
	if err != nil || string(response) != "QUIC through Proxy" {
		t.Fatalf("unexpected QUIC echo %q, %v", response, err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if stats := manager.Stats(); stats.Opened["direct"] != 1 {
		t.Fatalf("unexpected UDP sessions: %+v", stats)
	}
}

func TestDirectUDPFullCone(t *testing.T) {
	// Two STUN-like servers to verify Endpoint-Independent Mapping,
	// plus an unsolicited third peer to verify Endpoint-Independent Filtering.
	serverA, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverA.Close()
	serverB, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverB.Close()
	peerC, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peerC.Close()

	type capturedDatagram struct {
		peer   netip.AddrPort
		target netip.AddrPort
		data   []byte
	}
	type clientReply struct {
		from netip.AddrPort
		data string
	}
	inbound := make(chan capturedDatagram, 8)
	replies := make(chan clientReply, 8)
	listener := &capture.PacketListener{
		Transparent: true,
		ReadPacket: func(p []byte) (int, netip.AddrPort, netip.AddrPort, error) {
			pkt, ok := <-inbound
			if !ok {
				return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
			}
			n := copy(p, pkt.data)
			return n, pkt.peer, pkt.target, nil
		},
		Reply: func(_, from netip.AddrPort) (capture.Reply, error) {
			return capture.Reply{
				Write: func(p []byte) error {
					replies <- clientReply{from: from, data: string(p)}
					return nil
				},
				Close: func() {},
			}, nil
		},
	}

	manager := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{
			Name:     "direct",
			Outbound: config.Outbound{Type: "direct"},
			Network:  config.Network{MaxUDPSessions: 4, ConnectTimeout: time.Second, UDPTimeout: 2 * time.Second},
		}, nil
	})
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = manager.Serve(listener, nil) }()
	defer func() { close(inbound); <-stopped; manager.Close() }()

	clientPeer := netip.MustParseAddrPort("127.0.0.1:45678")
	addrA := serverA.LocalAddr().(*net.UDPAddr).AddrPort()
	addrB := serverB.LocalAddr().(*net.UDPAddr).AddrPort()
	addrC := peerC.LocalAddr().(*net.UDPAddr).AddrPort()

	// 1. Send from the same client peer to serverA and serverB.
	inbound <- capturedDatagram{peer: clientPeer, target: addrA, data: []byte("stun-a")}
	inbound <- capturedDatagram{peer: clientPeer, target: addrB, data: []byte("stun-b")}

	buf := make([]byte, 64)
	_ = serverA.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, mappedA, err := serverA.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "stun-a" {
		t.Fatalf("serverA read failed: %q, %v", buf[:n], err)
	}
	_ = serverB.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, mappedB, err := serverB.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "stun-b" {
		t.Fatalf("serverB read failed: %q, %v", buf[:n], err)
	}
	if mappedA != mappedB {
		t.Fatalf("expected endpoint-independent mapping, got %s vs %s", mappedA, mappedB)
	}

	// 2. Unsolicited third peerC sends a hole-punch packet to the mapped address.
	if _, err := peerC.WriteToUDPAddrPort([]byte("punch-from-c"), mappedA); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-replies:
		if got.from != addrC || got.data != "punch-from-c" {
			t.Fatalf("unexpected punch reply: %+v, want from %s", got, addrC)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for unsolicited hole-punch reply from peerC")
	}

	if stats := manager.Stats(); stats.Opened["direct"] != 1 {
		t.Fatalf("expected 1 shared direct UDP session, got %+v", stats)
	}
}

func BenchmarkUDPRelay(b *testing.B) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer server.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = server.WriteTo(buf[:n], addr)
		}
	}()

	listener, err := capture.ListenExplicitUDP(netip.MustParseAddrPort("127.0.0.1:0"), server.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		b.Fatal(err)
	}
	manager := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{Name: "direct", Outbound: config.Outbound{Type: "direct"},
			Network: config.Network{MaxUDPSessions: 4, ConnectTimeout: time.Second, UDPTimeout: 5 * time.Second}}, nil
	})
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = manager.Serve(listener, nil) }()
	defer func() { listener.Close(); <-stopped; manager.Close() }()

	client, err := net.Dial("udp", listener.LocalAddr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	payload := make([]byte, 1200)
	buf := make([]byte, 2048)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for range b.N {
		if _, err := client.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := client.Read(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func TestUDPOwnedHandoffLifecycleAndAccounting(t *testing.T) {
	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func(raw []byte) {
			puts.Add(1)
			for i := range raw {
				raw[i] = 0xCC
			}
		},
	)
	defer restore()

	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echo.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()
	echoTarget := echo.LocalAddr().(*net.UDPAddr).AddrPort()
	peer := netip.MustParseAddrPort("127.0.0.1:46000")
	noRouteTarget := netip.MustParseAddrPort("203.0.113.1:9999")
	dnsTarget := netip.MustParseAddrPort("198.51.100.53:53")

	type item struct {
		buf    packetbuf.Buffer
		peer   netip.AddrPort
		target netip.AddrPort
		err    error
	}
	in := make(chan item, 128)
	replies := make(chan string, 16)
	listener := &capture.PacketListener{
		Transparent: true,
		ReadOwnedPacket: func() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error) {
			it, ok := <-in
			if !ok {
				return packetbuf.Buffer{}, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
			}
			return it.buf, it.peer, it.target, it.err
		},
		Reply: func(_, _ netip.AddrPort) (capture.Reply, error) {
			return capture.Reply{
				Write: func(p []byte) error {
					replies <- string(p)
					return nil
				},
				Close: func() {},
			}, nil
		},
	}

	mgr := NewUDP(func(target netip.AddrPort) (Route, error) {
		if target == noRouteTarget {
			return Route{}, errors.New("no route")
		}
		return Route{
			Selected: "direct",
			Name:     "direct",
			Outbound: config.Outbound{Type: "direct"},
			Network:  config.Network{MaxUDPSessions: 1, ConnectTimeout: time.Second, UDPTimeout: 2 * time.Second},
		}, nil
	})

	dnsCopy := make(chan string, 4)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = mgr.Serve(listener, func(payload []byte, _, target netip.AddrPort) bool {
			if target.Port() == 53 {
				// Simulate dnsengine.SubmitPacket synchronous copy.
				copied := append([]byte(nil), payload...)
				go func() {
					time.Sleep(10 * time.Millisecond)
					dnsCopy <- string(copied)
				}()
				return true
			}
			return false
		})
	}()

	// 1. Invalid datagram must release buffer and increment invalidInput.
	in <- item{buf: packetbuf.Copy([]byte("bad")), err: capture.ErrInvalidDatagram}
	// 2. DNS 53 intercept must release buffer immediately without corrupting async copy.
	in <- item{buf: packetbuf.Copy([]byte("dns-query-payload")), peer: peer, target: dnsTarget}
	// 3. No route must release buffer without touching pendingBytes.
	in <- item{buf: packetbuf.Copy([]byte("unroutable")), peer: peer, target: noRouteTarget}
	// 4. Normal delivery through owned handoff.
	in <- item{buf: packetbuf.Copy([]byte("owned-hello")), peer: peer, target: echoTarget}

	select {
	case got := <-replies:
		if got != "owned-hello" {
			t.Fatalf("unexpected reply %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for owned-handoff reply")
	}
	select {
	case got := <-dnsCopy:
		if got != "dns-query-payload" {
			t.Fatalf("DNS async copy corrupted: %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNS copy")
	}

	// 5. Session limit drop (MaxUDPSessions == 1, second distinct peer).
	peer2 := netip.MustParseAddrPort("127.0.0.1:46001")
	in <- item{buf: packetbuf.Copy([]byte("over-limit")), peer: peer2, target: echoTarget}

	// 6. Close listener and manager cleanly.
	close(in)
	<-served
	mgr.Close()

	// 7. Test budget drop & queue full directly with submitOwnedWithLookup on a controlled queue.
	mgr2 := NewUDP(func(netip.AddrPort) (Route, error) {
		return Route{Selected: "direct", Name: "direct", Outbound: config.Outbound{Type: "direct"},
			Network: config.Network{MaxUDPSessions: 4}}, nil
	})
	q := make(chan udpPacket, queueSize)
	mgr2.directSessions[directKey{peer: peer, outbound: "direct"}] = &association{packets: q, outbound: "direct"}
	for range queueSize {
		mgr2.submitOwnedWithLookup(nil, nil, peer, echoTarget, packetbuf.Copy([]byte("fill")))
	}
	// Overflow queue: must release and NOT charge pendingBytes.
	mgr2.submitOwnedWithLookup(nil, nil, peer, echoTarget, packetbuf.Copy([]byte("overflow")))
	if st := mgr2.Stats(); st.Drops.QueueFull != 1 || st.PendingBytes != queueSize*64 {
		t.Fatalf("queue full accounting: %+v", st)
	}
	// Drain queue.
	for len(q) > 0 {
		mgr2.release(<-q)
	}
	// Over budget: must release and NOT deduct pendingBytes.
	mgr2.pendingBytes.Store(maxPendingBytes - 63)
	mgr2.submitOwnedWithLookup(nil, nil, peer, echoTarget, packetbuf.Copy([]byte("budget")))
	if st := mgr2.Stats(); st.Drops.Budget != 1 || st.PendingBytes != maxPendingBytes-63 {
		t.Fatalf("budget drop accounting: %+v", st)
	}
	mgr2.pendingBytes.Store(0)
	mgr2.Close()

	stats := mgr.Stats()
	if stats.PendingBytes != 0 || stats.Drops.InvalidInput != 1 || stats.Drops.NoRoute != 1 || stats.Drops.SessionLimit != 1 {
		t.Fatalf("unexpected mgr stats: %+v", stats)
	}
	if gets.Load() != puts.Load() {
		t.Fatalf("buffer leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}

func TestSOCKS5UDPSessionInPlaceAndFallback(t *testing.T) {
	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func(raw []byte) {
			puts.Add(1)
			for i := range raw {
				raw[i] = 0xBB
			}
		},
	)
	defer restore()

	// Local SOCKS5 UDP ASSOCIATE server that echoes UDP payloads back with matching SOCKS5 header.
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relayPort := uint16(relay.LocalAddr().(*net.UDPAddr).Port)

	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := relay.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			_, _ = relay.WriteToUDPAddrPort(buf[:n], addr)
		}
	}()

	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ctrlLn.Close()
	go func() {
		for {
			c, err := ctrlLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var greet [3]byte
				if _, err := io.ReadFull(conn, greet[:]); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				var req [10]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}
				_, _ = conn.Write(reply)
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	for _, ownedMode := range []bool{false, true} {
		modeName := "ReadPacket"
		if ownedMode {
			modeName = "ReadOwnedPacket"
		}
		t.Run(modeName, func(t *testing.T) {
			for _, target := range []netip.AddrPort{
				netip.MustParseAddrPort("198.51.100.10:443"),
				netip.MustParseAddrPort("[2001:db8::42]:8443"),
			} {
				type msg struct {
					payload []byte
				}
				in := make(chan msg, 16)
				out := make(chan []byte, 16)
				peer := netip.MustParseAddrPort("127.0.0.1:47000")
				var acquired, released atomic.Int32
				listener := &capture.PacketListener{
					Transparent: true,
					Reply: func(_, _ netip.AddrPort) (capture.Reply, error) {
						return capture.Reply{
							Write: func(p []byte) error {
								out <- append([]byte(nil), p...)
								return nil
							},
							Close: func() {},
						}, nil
					},
				}
				if ownedMode {
					listener.AcquireUDP = func(netip.AddrPort) (*capture.UDPFlow, error) {
						acquired.Add(1)
						return &capture.UDPFlow{
							Context: t.Context(), Release: func() { released.Add(1) },
							Send: func(_ netip.AddrPort, p []byte) error {
								out <- append([]byte(nil), p...)
								return nil
							},
						}, nil
					}
					listener.ReadOwnedPacket = func() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error) {
						m, ok := <-in
						if !ok {
							return packetbuf.Buffer{}, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
						}
						return packetbuf.CopyWithHeadroom(m.payload, packetbuf.SOCKS5Headroom), peer, target, nil
					}
				} else {
					listener.ReadPacket = func(p []byte) (int, netip.AddrPort, netip.AddrPort, error) {
						m, ok := <-in
						if !ok {
							return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
						}
						return copy(p, m.payload), peer, target, nil
					}
				}

				mgr := NewUDP(func(netip.AddrPort) (Route, error) {
					return Route{
						Selected: "http_with_fallback",
						Name:     "socks",
						Outbound: config.Outbound{Type: "socks5", Address: ctrlLn.Addr().String(), UDP: true},
						Network:  config.Network{MaxUDPSessions: 4, ConnectTimeout: 2 * time.Second, UDPTimeout: 2 * time.Second},
					}, nil
				})
				done := make(chan struct{})
				go func() { defer close(done); _ = mgr.Serve(listener, nil) }()

				// Cover in-place hit (1200B), partial headroom (50B), and zero-headroom fallback (64B).
				for _, size := range []int{1200, 50, 64} {
					want := make([]byte, size)
					for i := range want {
						want[i] = byte(i*19 + size)
					}
					in <- msg{payload: want}
					select {
					case got := <-out:
						if len(got) != size {
							t.Fatalf("size=%d got len=%d", size, len(got))
						}
						for i := range want {
							if got[i] != want[i] {
								t.Fatalf("payload mismatch at %d for size=%d", i, size)
							}
						}
					case <-time.After(2 * time.Second):
						t.Fatalf("timed out waiting for SOCKS5 echo size=%d target=%s", size, target)
					}
				}

				close(in)
				<-done
				mgr.Close()
				if ownedMode && (acquired.Load() != 1 || released.Load() != 1) {
					t.Fatalf("SOCKS5 association acquired %d tokens and released %d", acquired.Load(), released.Load())
				}
				if st := mgr.Stats(); st.PendingBytes != 0 || st.Failed != 0 || st.Dropped != 0 {
					t.Fatalf("unexpected SOCKS5 session stats: %+v", st)
				}
			}
		})
	}

	if gets.Load() != puts.Load() {
		t.Fatalf("buffer leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}

type simplifiedTestLookup struct {
	route *Route
	seen  map[netip.Addr]int
}

func (l *simplifiedTestLookup) Resolve(target netip.AddrPort) (*Route, error) {
	// Simulate IP-only simplified key lookup (ignoring port) returning shared read-only Route.
	if l.seen == nil {
		l.seen = make(map[netip.Addr]int)
	}
	l.seen[target.Addr()]++
	return l.route, nil
}

func TestUDPSimplifiedLookupPreservesRealTargets(t *testing.T) {
	// Two distinct UDP echo backends on the SAME IP (127.0.0.1) with DIFFERENT ports.
	startEcho := func(tag string) (*net.UDPConn, netip.AddrPort) {
		t.Helper()
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				reply := append([]byte(tag+":"), buf[:n]...)
				_, _ = c.WriteToUDPAddrPort(reply, addr)
			}
		}()
		t.Cleanup(func() { c.Close() })
		return c, c.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	_, targetA := startEcho("A")
	_, targetB := startEcho("B")

	type pkt struct {
		target  netip.AddrPort
		payload []byte
	}
	type reply struct {
		from netip.AddrPort
		body string
	}
	in := make(chan pkt, 8)
	out := make(chan reply, 8)
	peer := netip.MustParseAddrPort("127.0.0.1:41234")
	listener := &capture.PacketListener{
		ReadPacket: func(p []byte) (int, netip.AddrPort, netip.AddrPort, error) {
			m, ok := <-in
			if !ok {
				return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
			}
			return copy(p, m.payload), peer, m.target, nil
		},
		Reply: func(_ netip.AddrPort, from netip.AddrPort) (capture.Reply, error) {
			return capture.Reply{
				Write: func(data []byte) error {
					out <- reply{from: from, body: string(data)}
					return nil
				},
				Close: func() {},
			}, nil
		},
	}

	route := &Route{
		Selected:   "direct",
		Generation: 1,
		Name:       "direct",
		Outbound:   config.Outbound{Type: "direct"},
		Network:    config.Network{MaxUDPSessions: 8, ConnectTimeout: time.Second, UDPTimeout: 2 * time.Second},
	}
	mgr := NewUDPWithLookup(func() RouteLookup {
		return &simplifiedTestLookup{route: route}
	})
	done := make(chan struct{})
	go func() { defer close(done); _ = mgr.Serve(listener, nil) }()

	in <- pkt{target: targetA, payload: []byte("one")}
	in <- pkt{target: targetB, payload: []byte("two")}

	got := make(map[netip.AddrPort]string, 2)
	for range 2 {
		select {
		case r := <-out:
			got[r.from] = r.body
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for multi-target direct replies")
		}
	}
	if got[targetA] != "A:one" || got[targetB] != "B:two" {
		t.Fatalf("real targets not preserved: got=%v want A=%s B=%s", got, targetA, targetB)
	}

	close(in)
	<-done
	mgr.Close()
}
