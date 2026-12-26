package testnet

import (
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
)

func TestStartTCPUDP(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.1")
	errno := syscall.EADDRINUSE
	if runtime.GOOS == "windows" {
		errno = syscall.Errno(10013) // WSAEACCES from an exclusive bind.
	}
	conflict := &net.OpError{Op: "listen", Net: "udp", Err: errno}
	t.Run("new port after a bind conflict", func(t *testing.T) {
		var first netip.AddrPort
		address, err := StartTCPUDP(ip, func(candidate netip.AddrPort) error {
			if !first.IsValid() {
				first = candidate
				return conflict
			}
			tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(candidate))
			if err != nil {
				return err
			}
			defer tcp.Close()
			udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(candidate))
			if err == nil {
				udp.Close()
			}
			return err
		})
		if err != nil || !address.IsValid() || address == first {
			t.Fatalf("replacement for %s = %s, %v", first, address, err)
		}
	})
	t.Run("retry limit", func(t *testing.T) {
		seen := make(map[netip.AddrPort]bool)
		_, err := StartTCPUDP(ip, func(candidate netip.AddrPort) error {
			if seen[candidate] || len(seen) >= portAttempts {
				t.Fatalf("unexpected candidate %s after %d attempts", candidate, len(seen))
			}
			seen[candidate] = true
			return conflict
		})
		if len(seen) == 0 || !errors.Is(err, conflict) {
			t.Fatalf("gave up after %d candidates with %v", len(seen), err)
		}
	})
	t.Run("non-bind errors are returned", func(t *testing.T) {
		startupError := errors.New("config rejected")
		calls := 0
		_, err := StartTCPUDP(ip, func(netip.AddrPort) error {
			calls++
			return startupError
		})
		if calls != 1 || !errors.Is(err, startupError) {
			t.Fatalf("startup was called %d times, error = %v", calls, err)
		}
	})
}
