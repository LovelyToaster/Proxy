package outbound

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/packetbuf"
)

func TestSOCKS5UDPAssociation(t *testing.T) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	controlClosed := make(chan struct{})
	var once sync.Once
	closeControl := func() { once.Do(func() { close(controlClosed) }) }
	defer closeControl()
	addr := fixture(t, func(conn net.Conn) {
		if !expect(t, conn, "\x05\x01\x00") {
			return
		}
		io.WriteString(conn, "\x05\x00")
		if !expect(t, conn, "\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00") {
			return
		}
		reply := appendSocksAddress([]byte{5, 0, 0}, netip.AddrPortFrom(netip.IPv4Unspecified(), uint16(relay.LocalAddr().(*net.UDPAddr).Port)))
		conn.Write(reply)
		select {
		case <-controlClosed:
		case <-time.After(4 * time.Second):
		}
	})
	target := netip.MustParseAddrPort("[2001:db8::7]:443")
	conn, err := DialUDP(context.Background(), net.Dialer{}, config.Outbound{Type: "socks5", Address: addr, UDP: true}, target, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	relay.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	wire := make([]byte, 128)
	n, peer, err := relay.ReadFromUDPAddrPort(wire)
	if err != nil {
		t.Fatal(err)
	}
	expected := appendSocksAddress([]byte{0, 0, 0}, target)
	if string(wire[:n]) != string(expected)+"ping" {
		t.Fatalf("unexpected SOCKS5 datagram: %x", wire[:n])
	}
	wire[2] = 1
	if _, err := relay.WriteToUDPAddrPort(wire[:n], peer); err != nil {
		t.Fatal(err)
	}
	copy(wire, expected)
	copy(wire[len(expected):], "pong")
	if _, err := relay.WriteToUDPAddrPort(wire[:n], peer); err != nil {
		t.Fatal(err)
	}
	expect(t, conn, "pong")
	closeControl()
	if _, err := conn.Read(wire); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("UDP relay stayed open after TCP control closed: %v", err)
	}
}

type captureWriteConn struct {
	net.Conn
	last []byte
	err  error
}

func (c *captureWriteConn) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	c.last = append(c.last[:0], p...)
	return len(p), nil
}

func (c *captureWriteConn) Close() error { return nil }

func TestSOCKS5UDPWritePacketInPlaceAndFallback(t *testing.T) {
	targets := []struct {
		name      string
		target    netip.AddrPort
		headerLen int
	}{
		{"ipv4", netip.MustParseAddrPort("198.51.100.10:443"), 10},
		{"ipv6", netip.MustParseAddrPort("[2001:db8::7]:443"), 22},
	}

	for _, tc := range targets {
		t.Run(tc.name, func(t *testing.T) {
			sink := &captureWriteConn{}
			s := &socksUDP{
				Conn:   sink,
				header: appendSocksAddress([]byte{0, 0, 0}, tc.target),
			}
			if len(s.header) != tc.headerLen || len(s.header) > packetbuf.SOCKS5Headroom {
				t.Fatalf("header len=%d want %d", len(s.header), tc.headerLen)
			}

			// Test empty, partial headroom (50B in 64B class => 14B slack), exact-class boundary (64B => 0 slack),
			// in-place hit (1200B in 1280B class => 22B headroom), and max allowed payload.
			sizes := []int{0, 1, 50, 64, 1200, 65507 - tc.headerLen}
			for _, size := range sizes {
				payload := make([]byte, size)
				for i := range payload {
					payload[i] = byte(i*11 + 3)
				}
				buf := packetbuf.CopyWithHeadroom(payload, packetbuf.SOCKS5Headroom)
				n, err := s.WritePacket(buf)
				if err != nil {
					buf.Release()
					t.Fatalf("WritePacket size=%d: %v", size, err)
				}
				if n != size {
					buf.Release()
					t.Fatalf("WritePacket size=%d returned %d", size, n)
				}
				want := append(append([]byte(nil), s.header...), payload...)
				if !bytes.Equal(sink.last, want) {
					buf.Release()
					t.Fatalf("wire mismatch size=%d", size)
				}
				buf.Release()
			}

			// Oversized payload must fail cleanly.
			over := packetbuf.CopyWithHeadroom(make([]byte, 65507-tc.headerLen+1), packetbuf.SOCKS5Headroom)
			if _, err := s.WritePacket(over); err == nil {
				over.Release()
				t.Fatal("expected error for oversized SOCKS5 UDP payload")
			}
			over.Release()

			// Underlying write error must propagate.
			sink.err = errors.New("udp write failed")
			bufErr := packetbuf.CopyWithHeadroom([]byte("err"), packetbuf.SOCKS5Headroom)
			if _, err := s.WritePacket(bufErr); err == nil {
				bufErr.Release()
				t.Fatal("expected write error")
			}
			bufErr.Release()
			sink.err = nil

			// Ordinary Write must NOT mutate caller slice (even if caller slice has spare capacity before/after).
			backing := bytes.Repeat([]byte{0x77}, 64)
			callerSlice := backing[22:32]
			copy(callerSlice, "0123456789")
			origBacking := append([]byte(nil), backing...)
			if n, err := s.Write(callerSlice); err != nil || n != 10 {
				t.Fatalf("Write: n=%d err=%v", n, err)
			}
			if !bytes.Equal(backing, origBacking) {
				t.Fatal("ordinary Write mutated caller backing slice")
			}
		})
	}
}

func BenchmarkSOCKS5UDPWrite(b *testing.B) {
	sink := &captureWriteConn{}
	for _, tc := range []struct {
		name   string
		target netip.AddrPort
	}{
		{"ipv4", netip.MustParseAddrPort("198.51.100.10:443")},
		{"ipv6", netip.MustParseAddrPort("[2001:db8::7]:443")},
	} {
		s := &socksUDP{
			Conn:   sink,
			header: appendSocksAddress([]byte{0, 0, 0}, tc.target),
		}
		payload1200 := bytes.Repeat([]byte("a"), 1200)
		payload64 := bytes.Repeat([]byte("b"), 64)

		b.Run(tc.name+"/Write-copy-1200B", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(1200)
			for b.Loop() {
				if _, err := s.Write(payload1200); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/WritePacket-inplace-1200B", func(b *testing.B) {
			buf := packetbuf.CopyWithHeadroom(payload1200, packetbuf.SOCKS5Headroom)
			defer buf.Release()
			b.ReportAllocs()
			b.SetBytes(1200)
			for b.Loop() {
				if _, err := s.WritePacket(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/WritePacket-fallback-64B", func(b *testing.B) {
			buf := packetbuf.CopyWithHeadroom(payload64, packetbuf.SOCKS5Headroom)
			defer buf.Release()
			b.ReportAllocs()
			b.SetBytes(64)
			for b.Loop() {
				if _, err := s.WritePacket(buf); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
