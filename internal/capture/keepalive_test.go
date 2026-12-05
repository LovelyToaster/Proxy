//go:build windows || linux

package capture

import (
	"context"
	"net"
	"testing"
	"time"

	"proxy.local/m0/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func TestTCPKeepAliveSocketOptions(t *testing.T) {
	cases := []struct {
		name         string
		ka           config.TCPKeepAlive
		wantEnabled  bool
		wantIdle     int
		wantInterval int
		wantCount    int
	}{
		{
			name:         "default_linux_values",
			ka:           config.TCPKeepAlive{},
			wantEnabled:  true,
			wantIdle:     7200,
			wantInterval: 75,
			wantCount:    9,
		},
		{
			name:         "custom_values",
			ka:           config.TCPKeepAlive{Idle: 10 * time.Minute, Interval: 30 * time.Second, Count: 5},
			wantEnabled:  true,
			wantIdle:     600,
			wantInterval: 30,
			wantCount:    5,
		},
		{
			name:        "disabled",
			ka:          config.TCPKeepAlive{Enabled: boolPtr(false)},
			wantEnabled: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lc net.ListenConfig
			tc.ka.ApplyToListenConfig(&lc)
			ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			serverConnCh := make(chan *net.TCPConn, 1)
			go func() {
				c, err := ln.Accept()
				if err == nil {
					serverConnCh <- c.(*net.TCPConn)
				} else {
					serverConnCh <- nil
				}
			}()

			dialer := Dialer(config.Capture{Mode: "off"}, tc.ka)
			clientConnRaw, err := dialer.DialContext(context.Background(), "tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer clientConnRaw.Close()
			clientConn := clientConnRaw.(*net.TCPConn)

			serverConn := <-serverConnCh
			if serverConn == nil {
				t.Fatal("accept failed")
			}
			defer serverConn.Close()

			for _, item := range []struct {
				role string
				conn *net.TCPConn
			}{
				{"inbound", serverConn},
				{"outbound", clientConn},
			} {
				enabled, idle, interval, count := readTCPKeepAliveOptions(t, item.conn)
				if enabled != tc.wantEnabled {
					t.Fatalf("%s SO_KEEPALIVE = %v, want %v", item.role, enabled, tc.wantEnabled)
				}
				if tc.wantEnabled && (idle != tc.wantIdle || interval != tc.wantInterval || count != tc.wantCount) {
					t.Fatalf("%s keepalive = (%d, %d, %d), want (%d, %d, %d)",
						item.role, idle, interval, count, tc.wantIdle, tc.wantInterval, tc.wantCount)
				}
			}
		})
	}

	t.Run("apply_to_conn_override", func(t *testing.T) {
		var lc net.ListenConfig
		(config.TCPKeepAlive{}).ApplyToListenConfig(&lc)
		ln, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()

		serverConnCh := make(chan *net.TCPConn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				serverConnCh <- c.(*net.TCPConn)
			} else {
				serverConnCh <- nil
			}
		}()

		dialer := Dialer(config.Capture{Mode: "off"})
		clientConn, err := dialer.DialContext(context.Background(), "tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer clientConn.Close()
		serverConn := <-serverConnCh
		if serverConn == nil {
			t.Fatal("accept failed")
		}
		defer serverConn.Close()

		custom := config.TCPKeepAlive{Idle: 15 * time.Minute, Interval: 45 * time.Second, Count: 6}
		if err := custom.ApplyToConn(serverConn); err != nil {
			t.Fatal(err)
		}
		enabled, idle, interval, count := readTCPKeepAliveOptions(t, serverConn)
		if !enabled || idle != 900 || interval != 45 || count != 6 {
			t.Fatalf("after ApplyToConn(custom): enabled=%v (%d, %d, %d), want true (900, 45, 6)", enabled, idle, interval, count)
		}

		disabled := config.TCPKeepAlive{Enabled: boolPtr(false)}
		if err := disabled.ApplyToConn(serverConn); err != nil {
			t.Fatal(err)
		}
		enabled, _, _, _ = readTCPKeepAliveOptions(t, serverConn)
		if enabled {
			t.Fatal("after ApplyToConn(disabled): expected SO_KEEPALIVE=false")
		}
	})
}
