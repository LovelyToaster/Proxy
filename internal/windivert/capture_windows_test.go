//go:build windows

package windivert

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"proxy.local/m0/internal/packetbuf"
)

func makeTestUDPPacket(t *testing.T, src, dst netip.AddrPort, payload []byte) packet {
	t.Helper()
	is6 := src.Addr().Is6()
	hdr := 20
	if is6 {
		hdr = 40
	}
	raw := make([]byte, hdr+8+len(payload))
	if is6 {
		raw[0], raw[1], raw[6], raw[7] = 0x60, 0x00, 17, 64
		binary.BigEndian.PutUint16(raw[4:], uint16(8+len(payload)))
		copy(raw[8:24], src.Addr().AsSlice())
		copy(raw[24:40], dst.Addr().AsSlice())
	} else {
		raw[0], raw[1], raw[8], raw[9] = 0x45, 0x00, 64, 17
		binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)))
		copy(raw[12:16], src.Addr().AsSlice())
		copy(raw[16:20], dst.Addr().AsSlice())
	}
	binary.BigEndian.PutUint16(raw[hdr:], src.Port())
	binary.BigEndian.PutUint16(raw[hdr+2:], dst.Port())
	binary.BigEndian.PutUint16(raw[hdr+4:], uint16(8+len(payload)))
	copy(raw[hdr+8:], payload)
	p, err := parsePacket(raw)
	if err != nil {
		t.Fatalf("parsePacket: %v", err)
	}
	return p
}

func newTestCapture() *Capture {
	return &Capture{
		udp:       make(map[netip.AddrPort]*udpFlow),
		tokens:    make(map[uint64]*udpFlow),
		packets:   make(chan datagram, 512),
		flowLimit: 256,
	}
}

func TestCaptureQueueGradingAndRelease(t *testing.T) {
	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func(raw []byte) {
			puts.Add(1)
			for i := range raw {
				raw[i] = 0xAA
			}
		},
	)
	defer restore()

	g := newTestCapture()
	src := netip.MustParseAddrPort("127.0.0.1:41000")
	dst := netip.MustParseAddrPort("198.51.100.10:443")

	// Mixed payload sizes including empty, small, medium, and large (max UDP).
	sizes := []int{0, 1, 64, 1200, 8192, 65507}
	for _, size := range sizes {
		want := make([]byte, size)
		for i := range want {
			want[i] = byte((i + size) & 0xff)
		}
		p := makeTestUDPPacket(t, src, dst, want)
		if !g.queueUDP(p, [10]uint64{}, false) {
			t.Fatalf("queueUDP returned false for size=%d", size)
		}
		out := make([]byte, 65535)
		n, peer, target, err := g.ReadPacket(out)
		if err != nil {
			t.Fatalf("ReadPacket size=%d: %v", size, err)
		}
		if n != size || target != dst || !peer.Addr().Is6() || !bytes.Equal(out[:n], want) {
			t.Fatalf("ReadPacket mismatch size=%d got=%d target=%v", size, n, target)
		}
	}

	// Consumer buffer too small must return error and release pooled buffer.
	pSmall := makeTestUDPPacket(t, src, dst, bytes.Repeat([]byte("z"), 500))
	g.queueUDP(pSmall, [10]uint64{}, false)
	if _, _, _, err := g.ReadPacket(make([]byte, 100)); err == nil {
		t.Fatal("expected error for undersized consumer buffer")
	}

	// Fill all 512 queue slots and overflow by 10 packets.
	p1200 := makeTestUDPPacket(t, src, dst, bytes.Repeat([]byte("m"), 1200))
	for range 512 {
		g.queueUDP(p1200, [10]uint64{}, false)
	}
	for range 10 {
		g.queueUDP(p1200, [10]uint64{}, false)
	}
	if drops, _ := g.UDPDrops(); drops != 10 {
		t.Fatalf("UDPDrops = %d, want 10", drops)
	}

	// Simulate close drain of all 512 queued packets.
	close(g.packets)
	for pkt := range g.packets {
		pkt.buf.Release()
	}

	if gets.Load() != puts.Load() {
		t.Fatalf("buffer leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}

func TestCaptureQueueFull512LiveHeap(t *testing.T) {
	// Verify that 512 queued 1200B UDP packets add well under 2 MiB of live heap
	// (vs ~32 MiB when using fixed 65535B buffers).
	g := newTestCapture()
	src := netip.MustParseAddrPort("127.0.0.1:42000")
	dst := netip.MustParseAddrPort("198.51.100.20:443")
	p := makeTestUDPPacket(t, src, dst, bytes.Repeat([]byte("q"), 1200))

	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	for range 512 {
		g.queueUDP(p, [10]uint64{}, false)
	}

	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)

	var delta int64
	if after.HeapAlloc > before.HeapAlloc {
		delta = int64(after.HeapAlloc - before.HeapAlloc)
	}
	t.Logf("512 x 1200B queued live heap delta = %d KiB (%d bytes)", delta/1024, delta)

	close(g.packets)
	for pkt := range g.packets {
		pkt.buf.Release()
	}

	const maxAllowed = 2 << 20 // 2 MiB target
	if delta > maxAllowed {
		t.Fatalf("live heap delta %d KiB exceeds 2 MiB limit", delta/1024)
	}
}

func TestCaptureFragmentReassembledLargeUDP(t *testing.T) {
	// Verify a large UDP datagram reassembled from IPv4 fragments queues and reads without truncation.
	src := netip.MustParseAddrPort("192.0.2.5:50000")
	dst := netip.MustParseAddrPort("198.51.100.5:443")
	payload := make([]byte, 3000)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	full := makeTestUDPPacket(t, src, dst, payload).data

	// Split into two IPv4 fragments (first fragment carries 1480B IP payload, second carries remainder).
	const split = 1480
	frag1 := make([]byte, 20+split)
	copy(frag1[:20], full[:20])
	binary.BigEndian.PutUint16(frag1[2:], uint16(len(frag1)))
	binary.BigEndian.PutUint16(frag1[4:], 0x1234)
	binary.BigEndian.PutUint16(frag1[6:], 0x2000) // MF=1, offset=0
	copy(frag1[20:], full[20:20+split])

	rem := len(full) - (20 + split)
	frag2 := make([]byte, 20+rem)
	copy(frag2[:20], full[:20])
	binary.BigEndian.PutUint16(frag2[2:], uint16(len(frag2)))
	binary.BigEndian.PutUint16(frag2[4:], 0x1234)
	binary.BigEndian.PutUint16(frag2[6:], uint16(split/8)) // MF=0
	copy(frag2[20:], full[20+split:])

	var cache fragmentCache
	now := time.Now()
	_, _, waiting, err := cache.Add(frag1, [10]uint64{}, now)
	if err != nil || !waiting {
		t.Fatalf("frag1: waiting=%v err=%v", waiting, err)
	}
	assembled, _, waiting, err := cache.Add(frag2, [10]uint64{}, now)
	if err != nil || waiting {
		t.Fatalf("frag2: waiting=%v err=%v", waiting, err)
	}
	p, err := parsePacket(assembled)
	if err != nil {
		t.Fatalf("parsePacket assembled: %v", err)
	}
	g := newTestCapture()
	g.queueUDP(p, [10]uint64{}, false)
	out := make([]byte, 4096)
	n, _, target, err := g.ReadPacket(out)
	if err != nil || n != len(payload) || target != dst || !bytes.Equal(out[:n], payload) {
		t.Fatalf("reassembled UDP mismatch: n=%d target=%v err=%v", n, target, err)
	}
}

func TestReplyPacketFromErrorPathsReleaseBuffers(t *testing.T) {
	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func([]byte) { puts.Add(1) },
	)
	defer restore()

	g := newTestCapture()
	src := netip.MustParseAddrPort("127.0.0.1:43000")
	dst := netip.MustParseAddrPort("198.51.100.30:443")
	p := makeTestUDPPacket(t, src, dst, []byte("hi"))
	g.queueUDP(p, [10]uint64{}, false)
	_, peer, _, err := g.ReadPacket(make([]byte, 64))
	if err != nil {
		t.Fatal(err)
	}

	// Force g.closing = true after buildUDPResponse? Test closing directly, oversized, and expired token.
	if err := g.ReplyPacketFrom(peer, dst, make([]byte, 65508)); err == nil {
		t.Fatal("expected oversized reply error")
	}
	if err := g.ReplyPacketFrom(netip.MustParseAddrPort("127.0.0.1:1"), dst, []byte("x")); err == nil {
		t.Fatal("expected invalid token error")
	}
	if err := g.ReplyPacketFrom(tokenPeer(999999), dst, []byte("x")); err == nil {
		t.Fatal("expected expired token error")
	}
	g.closing.Store(true)
	if err := g.ReplyPacketFrom(peer, dst, []byte("x")); err == nil {
		t.Fatal("expected closed error")
	}

	// Simulate send failure when closing becomes true mid-send: construct with valid token and closing=false,
	// set closing=true right before g.send by calling buildUDPResponse + g.send directly.
	g.closing.Store(false)
	tpl := g.udp[src].template
	buf, err := buildUDPResponse(tpl, dst, src, []byte("fail-send"))
	if err != nil {
		t.Fatal(err)
	}
	g.closing.Store(true)
	var addr [10]uint64
	sendErr := g.send(buf.Bytes(), &addr, true)
	buf.Release()
	if sendErr == nil {
		t.Fatal("expected net.ErrClosed from g.send")
	}

	if gets.Load() != puts.Load() {
		t.Fatalf("buffer leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}
