// Package testnet provides network fixtures for tests.
package testnet

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"syscall"
)

const portAttempts = 8

// StartTCPUDP checks that TCP and UDP can bind the same address, releases both
// sockets, then calls start. A bind conflict during handoff selects a new port.
func StartTCPUDP(ip netip.Addr, start func(netip.AddrPort) error) (netip.AddrPort, error) {
	tried := make(map[netip.AddrPort]struct{}, portAttempts)
	var lastConflict error
	for range portAttempts {
		address, err := checkTCPUDP(ip, tried)
		if err == nil {
			if !address.IsValid() {
				continue
			}
			err = start(address)
			if err == nil {
				return address, nil
			}
		}
		if !bindConflict(err) {
			return netip.AddrPort{}, err
		}
		lastConflict = err
	}
	return netip.AddrPort{}, fmt.Errorf("no TCP/UDP port after %d attempts: %w", portAttempts, lastConflict)
}

func checkTCPUDP(ip netip.Addr, tried map[netip.AddrPort]struct{}) (netip.AddrPort, error) {
	udp, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer udp.Close()
	address := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	if _, ok := tried[address]; ok {
		return netip.AddrPort{}, nil
	}
	tried[address] = struct{}{}
	tcp, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
	if err != nil {
		return netip.AddrPort{}, err
	}
	defer tcp.Close()
	return address, nil
}

func bindConflict(err error) bool {
	var op *net.OpError
	if !errors.As(err, &op) || op.Op != "listen" {
		return false
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return true
	}
	const (
		wsaeacces     syscall.Errno = 10013
		wsaeaddrinuse syscall.Errno = 10048
	)
	return runtime.GOOS == "windows" && (errors.Is(err, wsaeacces) || errors.Is(err, wsaeaddrinuse))
}
