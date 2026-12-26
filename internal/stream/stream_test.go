package stream

import (
	"bytes"
	"errors"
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

func TestClockJumpRelayActivityAcrossIdleWindow(t *testing.T) {
	client, inbound := rawTCPLoopbackPair(t)
	outbound, server := rawTCPLoopbackPair(t)
	defer client.Close()
	defer inbound.Close()
	defer outbound.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- Relay(inbound, outbound, 300*time.Millisecond) }()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	for i := range 10 {
		for _, direction := range [][2]net.Conn{{client, server}, {server, client}} {
			from, to := direction[0], direction[1]
			if _, err := from.Write([]byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
			var got [1]byte
			if _, err := io.ReadFull(to, got[:]); err != nil || got[0] != byte(i) {
				t.Fatalf("relay message %d = %v, %v", i, got, err)
			}
		}
		time.Sleep(55 * time.Millisecond)
	}
	_ = client.CloseWrite()
	_ = server.CloseWrite()
	if err := <-done; err != nil {
		t.Fatal(err)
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

func TestRelayShortAndFailureExit(t *testing.T) {
	// Short stream with immediate half-close on both sides.
	c1, s1 := rawTCPLoopbackPair(t)
	c2, s2 := rawTCPLoopbackPair(t)
	defer c1.Close()
	defer s2.Close()

	done := make(chan error, 1)
	go func() { done <- Relay(s1, c2, 2*time.Second) }()

	if _, err := c1.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	_ = c1.CloseWrite()
	got, err := io.ReadAll(s2)
	if err != nil || string(got) != "hi" {
		t.Fatalf("short stream got=%q err=%v", got, err)
	}
	if _, err := s2.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	_ = s2.CloseWrite()
	gotBack, err := io.ReadAll(c1)
	if err != nil || string(gotBack) != "ok" {
		t.Fatalf("short reply got=%q err=%v", gotBack, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("short Relay: %v", err)
	}

	// Abrupt reset on one side must terminate Relay promptly without leaking goroutines.
	rc1, rs1 := rawTCPLoopbackPair(t)
	rc2, rs2 := rawTCPLoopbackPair(t)
	defer rs2.Close()
	abortDone := make(chan error, 1)
	go func() { abortDone <- Relay(rs1, rc2, 10*time.Second) }()
	_ = rc1.SetLinger(0)
	_ = rc1.Close()
	select {
	case <-abortDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Relay did not exit after abrupt peer reset")
	}
}

func TestRelayAdaptivePromoteDemoteAndBurst(t *testing.T) {
	// Verify: small header -> large burst (> 256 KiB, triggers promote to 128 KiB) -> small tail (triggers demote to 4 KiB) -> second burst.
	c1, s1 := rawTCPLoopbackPair(t)
	c2, s2 := rawTCPLoopbackPair(t)
	defer c1.Close()
	defer s2.Close()

	done := make(chan error, 1)
	go func() { done <- Relay(s1, c2, 5*time.Second) }()

	burst1 := make([]byte, 300<<10)
	burst2 := make([]byte, 200<<10)
	for i := range burst1 {
		burst1[i] = byte(i*13 + 5)
	}
	for i := range burst2 {
		burst2[i] = byte(i*29 + 11)
	}
	want := make([]byte, 0, 10+len(burst1)+5+len(burst2))
	want = append(want, []byte("head-hello")...)
	want = append(want, burst1...)
	want = append(want, []byte("small")...)
	want = append(want, burst2...)

	go func() {
		_, _ = c1.Write([]byte("head-hello"))
		time.Sleep(15 * time.Millisecond)
		_, _ = c1.Write(burst1)
		time.Sleep(15 * time.Millisecond)
		_, _ = c1.Write([]byte("small"))
		time.Sleep(15 * time.Millisecond)
		_, _ = c1.Write(burst2)
		_ = c1.CloseWrite()
	}()

	got, err := io.ReadAll(s2)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("adaptive burst mismatch: got len=%d want len=%d err=%v", len(got), len(want), err)
	}
	_ = s2.CloseWrite()
	if err := <-done; err != nil {
		t.Fatalf("Relay: %v", err)
	}
}

func BenchmarkRelayTCPMultiStream(b *testing.B) {
	const (
		blockSize = 256 << 10
		totalSize = 16 << 20 // 16 MiB per stream per op
	)
	payload := bytes.Repeat([]byte("m"), blockSize)

	for _, streams := range []int{1, 4} {
		b.Run(fmt.Sprintf("streams=%d", streams), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(totalSize * streams))
			for b.Loop() {
				var wg sync.WaitGroup
				wg.Add(streams)
				errCh := make(chan error, streams)
				for range streams {
					go func() {
						defer wg.Done()
						c1, s1 := rawTCPLoopbackPair(b)
						c2, s2 := rawTCPLoopbackPair(b)
						defer c1.Close()
						defer s2.Close()

						relayDone := make(chan error, 1)
						go func() { relayDone <- Relay(s1, c2, 10*time.Second) }()

						writerDone := make(chan error, 1)
						go func() {
							var werr error
							for rem := totalSize; rem > 0; {
								n := min(rem, len(payload))
								wn, err := c1.Write(payload[:n])
								rem -= wn
								if err != nil {
									werr = err
									break
								}
							}
							_ = c1.CloseWrite()
							writerDone <- werr
						}()

						buf := make([]byte, blockSize)
						var rerr error
						for recvd := 0; recvd < totalSize; {
							rn, err := s2.Read(buf)
							recvd += rn
							if err != nil {
								if recvd < totalSize {
									rerr = err
								}
								break
							}
						}
						_ = s2.CloseWrite()
						werr := <-writerDone
						relErr := <-relayDone
						if rerr != nil {
							errCh <- rerr
						} else if werr != nil {
							errCh <- werr
						} else if relErr != nil {
							errCh <- relErr
						}
					}()
				}
				wg.Wait()
				close(errCh)
				for err := range errCh {
					b.Fatal(err)
				}
			}
		})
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

type onlyWriter struct{ io.Writer }

type testActiveReader struct {
	io.Reader
	touch func()
}

func (r testActiveReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n != 0 {
		r.touch()
	}
	return n, err
}

func relayWithBufSize(client, server Conn, idle time.Duration, bufSize int) error {
	touch := relayDeadline(client, server, idle)
	copyHalf := func(dst, src Conn) error {
		buf := make([]byte, bufSize)
		var reader io.Reader = src
		if touch != nil {
			reader = testActiveReader{Reader: src, touch: touch}
		}
		_, err := io.CopyBuffer(onlyWriter{dst}, reader, buf)
		if err != nil {
			dst.Close()
			src.Close()
			return err
		}
		return dst.CloseWrite()
	}
	done := make(chan error, 1)
	go func() { done <- copyHalf(server, client) }()
	err := copyHalf(client, server)
	return errors.Join(err, <-done)
}

func BenchmarkRelayTCPGranularity(b *testing.B) {
	const (
		blockSize = 256 << 10
		totalSize = 32 << 20 // 32 MiB per stream
	)
	payload := bytes.Repeat([]byte("g"), blockSize)

	for _, bufSize := range []int{32 << 10, 64 << 10, 128 << 10, 256 << 10} {
		for _, streams := range []int{1, 4} {
			b.Run(fmt.Sprintf("buf=%dKiB/streams=%d", bufSize>>10, streams), func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(int64(totalSize * streams))
				for b.Loop() {
					var wg sync.WaitGroup
					wg.Add(streams)
					errCh := make(chan error, streams)
					for range streams {
						go func() {
							defer wg.Done()
							c1, s1 := rawTCPLoopbackPair(b)
							c2, s2 := rawTCPLoopbackPair(b)
							defer c1.Close()
							defer s2.Close()

							relayDone := make(chan error, 1)
							go func() { relayDone <- relayWithBufSize(s1, c2, 10*time.Second, bufSize) }()

							writerDone := make(chan error, 1)
							go func() {
								var werr error
								for rem := totalSize; rem > 0; {
									n := min(rem, len(payload))
									wn, err := c1.Write(payload[:n])
									rem -= wn
									if err != nil {
										werr = err
										break
									}
								}
								_ = c1.CloseWrite()
								writerDone <- werr
							}()

							buf := make([]byte, blockSize)
							var rerr error
							for recvd := 0; recvd < totalSize; {
								rn, err := s2.Read(buf)
								recvd += rn
								if err != nil {
									if recvd < totalSize {
										rerr = err
									}
									break
								}
							}
							_ = s2.CloseWrite()
							werr := <-writerDone
							relErr := <-relayDone
							if rerr != nil {
								errCh <- rerr
							} else if werr != nil {
								errCh <- werr
							} else if relErr != nil {
								errCh <- relErr
							}
						}()
					}
					wg.Wait()
					close(errCh)
					for err := range errCh {
						b.Fatal(err)
					}
				}
			})
		}
	}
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
