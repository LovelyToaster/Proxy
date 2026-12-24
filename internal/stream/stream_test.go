package stream

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"
)

type closeWriteConn struct {
	net.Conn
}

func (c closeWriteConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

func rawTCPLoopbackPair(t testing.TB) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-ch
	if server == nil {
		client.Close()
		t.Fatal("accept failed")
	}
	return client.(*net.TCPConn), server.(*net.TCPConn)
}

func tcpLoopbackPair(t testing.TB) (Conn, Conn) {
	client, server := rawTCPLoopbackPair(t)
	return closeWriteConn{client}, closeWriteConn{server}
}

func TestRelayBidirectionalAndIdle(t *testing.T) {
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer s2.Close()

	done := make(chan error, 1)
	go func() {
		done <- Relay(s1, c2, 2*time.Second)
	}()

	msg := bytes.Repeat([]byte("hello-proxy-"), 1024)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := c1.Write(msg); err != nil {
			t.Error(err)
		}
		_ = c1.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		got, err := io.ReadAll(s2)
		if err != nil || !bytes.Equal(got, msg) {
			t.Errorf("got len=%d err=%v", len(got), err)
		}
		_ = s2.CloseWrite()
	}()
	wg.Wait()
	if err := <-done; err != nil {
		t.Fatalf("Relay: %v", err)
	}
}

func TestRelayIdleTimeout(t *testing.T) {
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer s2.Close()

	start := time.Now()
	err := Relay(s1, c2, 80*time.Millisecond)
	if err == nil {
		t.Fatal("expected idle timeout error")
	}
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("closed too early: %v", elapsed)
	}
}

func TestRelayIdleTimeoutDisabled(t *testing.T) {
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer s2.Close()

	done := make(chan error, 1)
	go func() {
		done <- Relay(s1, c2, 0)
	}()

	time.Sleep(120 * time.Millisecond)

	msg := []byte("keepalive-after-idle")
	reply := []byte("ack-after-idle")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if _, err := c1.Write(msg); err != nil {
			t.Error(err)
			return
		}
		_ = c1.CloseWrite()
		got, err := io.ReadAll(c1)
		if err != nil || !bytes.Equal(got, reply) {
			t.Errorf("client read got=%q err=%v", got, err)
		}
	}()
	go func() {
		defer wg.Done()
		got, err := io.ReadAll(s2)
		if err != nil || !bytes.Equal(got, msg) {
			t.Errorf("server read got=%q err=%v", got, err)
			return
		}
		if _, err := s2.Write(reply); err != nil {
			t.Error(err)
			return
		}
		_ = s2.CloseWrite()
	}()
	wg.Wait()
	if err := <-done; err != nil {
		t.Fatalf("Relay with idle=0: %v", err)
	}
}

func TestRelayTCPLiveHeapAndLargeData(t *testing.T) {
	// Verify large bidirectional transfer integrity on raw *net.TCPConn for both idle>0 and idle=0,
	// including half-close and both-side cancellation.
	for _, idle := range []time.Duration{5 * time.Second, 0} {
		name := "idle=5s"
		if idle == 0 {
			name = "idle=0"
		}
		t.Run(name, func(t *testing.T) {
			c1, s1 := rawTCPLoopbackPair(t)
			c2, s2 := rawTCPLoopbackPair(t)
			defer c1.Close()
			defer s2.Close()

			done := make(chan error, 1)
			go func() { done <- Relay(s1, c2, idle) }()

			const total = 4 << 20 // 4 MiB each direction
			up := make([]byte, total)
			down := make([]byte, total)
			for i := range total {
				up[i] = byte(i*31 + 7)
				down[i] = byte(i*17 + 3)
			}

			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				if _, err := c1.Write(up); err != nil {
					t.Errorf("c1 write: %v", err)
				}
				_ = c1.CloseWrite()
			}()
			go func() {
				defer wg.Done()
				got, err := io.ReadAll(s2)
				if err != nil || !bytes.Equal(got, up) {
					t.Errorf("s2 read mismatch len=%d err=%v", len(got), err)
				}
			}()
			go func() {
				defer wg.Done()
				if _, err := s2.Write(down); err != nil {
					t.Errorf("s2 write: %v", err)
				}
				_ = s2.CloseWrite()
			}()
			go func() {
				defer wg.Done()
				got, err := io.ReadAll(c1)
				if err != nil || !bytes.Equal(got, down) {
					t.Errorf("c1 read mismatch len=%d err=%v", len(got), err)
				}
			}()
			wg.Wait()
			if err := <-done; err != nil {
				t.Fatalf("Relay %s: %v", name, err)
			}
		})
	}

	// Verify both-side cancellation terminates Relay promptly.
	c1, s1 := rawTCPLoopbackPair(t)
	c2, s2 := rawTCPLoopbackPair(t)
	done := make(chan error, 1)
	go func() { done <- Relay(s1, c2, 30*time.Second) }()
	_ = c1.Close()
	_ = s2.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not return after both sides closed")
	}
}

func TestRelayDualStackTCP(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	ln.Close()
	pair6 := func() (*net.TCPConn, *net.TCPConn) {
		l, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		ch := make(chan net.Conn, 1)
		go func() { c, _ := l.Accept(); ch <- c }()
		cli, err := net.Dial("tcp6", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		srv := <-ch
		return cli.(*net.TCPConn), srv.(*net.TCPConn)
	}
	c1, s1 := pair6()
	c2, s2 := pair6()
	defer c1.Close()
	defer s2.Close()
	done := make(chan error, 1)
	go func() { done <- Relay(s1, c2, 2*time.Second) }()
	msg := bytes.Repeat([]byte("ipv6-tcp-relay"), 256)
	go func() {
		_, _ = c1.Write(msg)
		_ = c1.CloseWrite()
	}()
	got, err := io.ReadAll(s2)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("ipv6 read mismatch len=%d err=%v", len(got), err)
	}
	_ = s2.CloseWrite()
	if err := <-done; err != nil {
		t.Fatalf("ipv6 Relay: %v", err)
	}
}

func TestRelayFallbackNonInterfaceConn(t *testing.T) {
	// Ensure non-ReaderFrom / non-WriterTo Conn uses pooled CopyBuffer cleanly.
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer s2.Close()
	if _, ok := s1.(io.ReaderFrom); ok {
		t.Fatal("test fixture unexpectedly implements ReaderFrom")
	}
	if _, ok := s1.(io.WriterTo); ok {
		t.Fatal("test fixture unexpectedly implements WriterTo")
	}
	done := make(chan error, 1)
	go func() { done <- Relay(s1, c2, 0) }()
	payload := bytes.Repeat([]byte("fallback-"), 4096)
	go func() {
		_, _ = c1.Write(payload)
		_ = c1.CloseWrite()
	}()
	got, err := io.ReadAll(s2)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("fallback read len=%d err=%v", len(got), err)
	}
	_ = s2.CloseWrite()
	if err := <-done; err != nil {
		t.Fatalf("fallback Relay: %v", err)
	}
}

func BenchmarkRelay(b *testing.B) {
	const chunk = 64 * 1024
	payload := bytes.Repeat([]byte("a"), chunk)
	buf := make([]byte, chunk)

	c1, s1 := tcpLoopbackPair(b)
	c2, s2 := tcpLoopbackPair(b)
	defer c1.Close()
	defer s2.Close()

	done := make(chan error, 1)
	go func() {
		done <- Relay(s1, c2, 10*time.Second)
	}()

	b.ReportAllocs()
	b.SetBytes(chunk)
	b.ResetTimer()
	for range b.N {
		if _, err := c1.Write(payload); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(s2, buf); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	_ = c1.CloseWrite()
	_ = s2.CloseWrite()
	<-done
}

func BenchmarkRelayTCP(b *testing.B) {
	const chunk = 64 * 1024
	payload := bytes.Repeat([]byte("a"), chunk)
	buf := make([]byte, chunk)

	for _, idle := range []time.Duration{10 * time.Second, 0} {
		name := "idle=10s"
		if idle == 0 {
			name = "idle=0"
		}
		b.Run(name, func(b *testing.B) {
			c1, s1 := rawTCPLoopbackPair(b)
			c2, s2 := rawTCPLoopbackPair(b)
			defer c1.Close()
			defer s2.Close()

			done := make(chan error, 1)
			go func() {
				done <- Relay(s1, c2, idle)
			}()

			b.ReportAllocs()
			b.SetBytes(chunk)
			b.ResetTimer()
			for range b.N {
				if _, err := c1.Write(payload); err != nil {
					b.Fatal(err)
				}
				if _, err := io.ReadFull(s2, buf); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			_ = c1.CloseWrite()
			_ = s2.CloseWrite()
			<-done
		})
	}
}

func measureRelayLiveHeap(tb testing.TB, count int, idle time.Duration) (deltaBytes int64) {
	tb.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	dialPair := func() (*net.TCPConn, *net.TCPConn) {
		ch := make(chan net.Conn, 1)
		go func() {
			c, _ := ln.Accept()
			ch <- c
		}()
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			tb.Fatal(err)
		}
		s := <-ch
		if s == nil {
			c.Close()
			tb.Fatal("accept failed")
		}
		return c.(*net.TCPConn), s.(*net.TCPConn)
	}

	runtime.GC()
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	type pair struct {
		c1, s1, c2, s2 *net.TCPConn
		done           chan error
	}
	pairs := make([]pair, count)
	ping := []byte("ping")
	pong := []byte("pong")
	var buf [4]byte
	for i := range count {
		c1, s1 := dialPair()
		c2, s2 := dialPair()
		done := make(chan error, 1)
		go func() { done <- Relay(s1, c2, idle) }()
		if _, err := c1.Write(ping); err != nil {
			tb.Fatal(err)
		}
		if _, err := io.ReadFull(s2, buf[:]); err != nil {
			tb.Fatal(err)
		}
		if _, err := s2.Write(pong); err != nil {
			tb.Fatal(err)
		}
		if _, err := io.ReadFull(c1, buf[:]); err != nil {
			tb.Fatal(err)
		}
		pairs[i] = pair{c1: c1, s1: s1, c2: c2, s2: s2, done: done}
	}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&after)

	for _, p := range pairs {
		_ = p.c1.SetLinger(0)
		_ = p.s2.SetLinger(0)
		_ = p.s1.SetLinger(0)
		_ = p.c2.SetLinger(0)
		_ = p.c1.Close()
		_ = p.s2.Close()
		<-p.done
	}
	if after.HeapAlloc > before.HeapAlloc {
		return int64(after.HeapAlloc - before.HeapAlloc)
	}
	return 0
}

func BenchmarkRelayLiveHeap(b *testing.B) {
	for _, count := range []int{32, 128} {
		for _, idle := range []time.Duration{30 * time.Second, 0} {
			idleName := "idle=30s"
			if idle == 0 {
				idleName = "idle=0"
			}
			b.Run(fmt.Sprintf("conns=%d/%s", count, idleName), func(b *testing.B) {
				var totalDelta int64
				b.ResetTimer()
				for range b.N {
					totalDelta += measureRelayLiveHeap(b, count, idle)
				}
				b.StopTimer()
				avg := float64(totalDelta) / float64(b.N)
				b.ReportMetric(avg/1024.0, "live-heap-KiB")
				b.ReportMetric(avg/float64(count), "live-heap-B/conn")
			})
		}
	}
}
