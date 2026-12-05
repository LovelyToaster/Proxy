//go:build windows

package capture

import (
	"net"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	winTCPKeepIdle     = 0x03
	winTCPKeepCount    = 0x10
	winTCPKeepInterval = 0x11
)

func readTCPKeepAliveOptions(t *testing.T, conn *net.TCPConn) (enabled bool, idle, interval, count int) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sockErr error
	var soKA, kIdle, kIntvl, kCnt int
	if err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		soKA, sockErr = windows.GetsockoptInt(handle, windows.SOL_SOCKET, windows.SO_KEEPALIVE)
		if sockErr != nil || soKA == 0 {
			return
		}
		kIdle, sockErr = windows.GetsockoptInt(handle, windows.IPPROTO_TCP, winTCPKeepIdle)
		if sockErr != nil {
			return
		}
		kIntvl, sockErr = windows.GetsockoptInt(handle, windows.IPPROTO_TCP, winTCPKeepInterval)
		if sockErr != nil {
			return
		}
		kCnt, sockErr = windows.GetsockoptInt(handle, windows.IPPROTO_TCP, winTCPKeepCount)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	return soKA != 0, kIdle, kIntvl, kCnt
}
