package outbound

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/stream"
)

func fixture(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		serve(conn)
	}()
	t.Cleanup(func() { listener.Close(); <-finished })
	return listener.Addr().String()
}

func expect(t *testing.T, conn io.Reader, want string) bool {
	t.Helper()
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != want {
		t.Errorf("read %q, want %q: %v", buf, want, err)
		return false
	}
	return true
}

func TestHTTPConnectBufferedIPv6(t *testing.T) {
	target := netip.MustParseAddrPort("[2001:db8::42]:443")
	addr := fixture(t, func(conn net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			t.Error(err)
			return
		}
		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pass"))
		if req.Method != "CONNECT" || req.Host != target.String() || req.Header.Get("Proxy-Authorization") != wantAuth {
			t.Errorf("incorrect HTTP CONNECT request: %s %s", req.Method, req.Host)
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nbuffered")
		if expect(t, conn, "ping") {
			io.WriteString(conn, "pong")
		}
	})
	conn, err := Dial(context.Background(), net.Dialer{}, config.Outbound{Type: "http", Address: addr, Username: "user", Password: "pass"}, target, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if !expect(t, conn, "buffered") {
		return
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	expect(t, conn, "pong")
}

func TestSOCKS5ConnectAuth(t *testing.T) {
	for _, target := range []netip.AddrPort{netip.MustParseAddrPort("192.0.2.6:443"), netip.MustParseAddrPort("[2001:db8::42]:443")} {
		t.Run(target.String(), func(t *testing.T) {
			addr := fixture(t, func(conn net.Conn) {
				if !expect(t, conn, "\x05\x01\x02") {
					return
				}
				io.WriteString(conn, "\x05\x02")
				if !expect(t, conn, "\x01\x04user\x04pass") {
					return
				}
				io.WriteString(conn, "\x01\x00")
				kind := byte(1)
				if target.Addr().Is6() {
					kind = 4
				}
				request := string([]byte{5, 1, 0, kind}) + string(target.Addr().AsSlice()) + "\x01\xbb"
				if !expect(t, conn, request) {
					return
				}
				io.WriteString(conn, "\x05\x00\x00\x03\x03lab\x01\xbb")
				if expect(t, conn, "ping") {
					io.WriteString(conn, "pong")
				}
			})
			conn, err := Dial(context.Background(), net.Dialer{}, config.Outbound{Type: "socks5", Address: addr, Username: "user", Password: "pass"}, target, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(conn, "ping"); err != nil {
				t.Fatal(err)
			}
			expect(t, conn, "pong")
		})
	}
}

func TestHTTPConnectBufferedThroughStreamRelay(t *testing.T) {
	// Regression test: bufferedConn embeds *net.TCPConn which implements io.WriterTo.
	// With idle == 0 (no activeReader wrapper), stream.Relay must NOT bypass pre-read HTTP CONNECT bytes.
	for _, idle := range []time.Duration{2 * time.Second, 0} {
		name := "idle=2s"
		if idle == 0 {
			name = "idle=0"
		}
		t.Run(name, func(t *testing.T) {
			target := netip.MustParseAddrPort("192.0.2.9:443")
			preread := "early-server-banner-bytes"
			tail := "-and-streaming-tail"
			addr := fixture(t, func(conn net.Conn) {
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					t.Error(err)
					return
				}
				if req.Method != "CONNECT" || req.Host != target.String() {
					t.Errorf("unexpected CONNECT request: %s %s", req.Method, req.Host)
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"+preread)
				if expect(t, conn, "client-hello") {
					_, _ = io.WriteString(conn, tail)
				}
			})

			upstream, err := Dial(context.Background(), net.Dialer{}, config.Outbound{Type: "http", Address: addr}, target, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accCh := make(chan *net.TCPConn, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					accCh <- c.(*net.TCPConn)
				}
			}()
			client, err := net.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			serverSide := <-accCh
			defer serverSide.Close()

			relayDone := make(chan error, 1)
			go func() {
				relayDone <- stream.Relay(serverSide, upstream, idle)
			}()

			client.SetDeadline(time.Now().Add(2 * time.Second))
			gotPre := make([]byte, len(preread))
			if _, err := io.ReadFull(client, gotPre); err != nil {
				t.Fatalf("read preread: %v", err)
			}
			if !bytes.Equal(gotPre, []byte(preread)) {
				t.Fatalf("preread mismatch: got %q want %q", gotPre, preread)
			}
			if _, err := io.WriteString(client, "client-hello"); err != nil {
				t.Fatal(err)
			}
			_ = client.(*net.TCPConn).CloseWrite()
			gotTail, err := io.ReadAll(client)
			if err != nil || string(gotTail) != tail {
				t.Fatalf("tail mismatch: got %q want %q err=%v", gotTail, tail, err)
			}
			if err := <-relayDone; err != nil {
				t.Fatalf("Relay: %v", err)
			}
		})
	}
}
