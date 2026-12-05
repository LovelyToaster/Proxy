//go:build linux

package capture

import (
	"net"
	"syscall"
	"testing"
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
		sfd := int(fd)
		soKA, sockErr = syscall.GetsockoptInt(sfd, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		if sockErr != nil || soKA == 0 {
			return
		}
		kIdle, sockErr = syscall.GetsockoptInt(sfd, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE)
		if sockErr != nil {
			return
		}
		kIntvl, sockErr = syscall.GetsockoptInt(sfd, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL)
		if sockErr != nil {
			return
		}
		kCnt, sockErr = syscall.GetsockoptInt(sfd, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT)
	}); err != nil {
		t.Fatal(err)
	}
	if sockErr != nil {
		t.Fatal(sockErr)
	}
	return soKA != 0, kIdle, kIntvl, kCnt
}
