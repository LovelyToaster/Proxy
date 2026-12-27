package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/linuxsocket"
)

const (
	bypassMark   = 0x20000000
	captureMark  = "0x40000000"
	mask         = "0x60000000"
	rulePriority = "11000"
	routeTable   = "100"
)

func checkNamespace(expected string, host ...bool) error {
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	allowHost := len(host) > 0 && host[0]
	if allowHost {
		if expected != "" && current != expected {
			return errors.New("capture network namespace does not match configuration")
		}
		return nil
	}
	parent, err := os.Readlink("/proc/1/ns/net")
	if err != nil {
		return err
	}
	if expected != current || current == parent {
		return errors.New("capture requires the configured isolated network namespace, distinct from PID 1")
	}
	return nil
}

func isHostScope(c config.Capture) bool {
	return c.Scope == "global" || c.Scope == "gateway"
}

func isHostGateway(c config.Capture) bool {
	return c.Mode == "gateway" && isHostScope(c)
}

func capturesLocal(c config.Capture) bool {
	return c.Mode == "local" || isHostGateway(c)
}

func Listen(c config.Capture, keepAlive ...config.TCPKeepAlive) ([]Listener, error) {
	if c.Mode == "windivert" {
		return nil, errors.New("WinDivert capture requires Windows")
	}
	if c.Mode == "off" {
		return nil, nil
	}
	if err := checkNamespace(c.Namespace, isHostScope(c)); err != nil {
		return nil, err
	}
	if isHostScope(c) && capturesLocal(c) && os.Geteuid() == 0 {
		return nil, errors.New("global/gateway host capture requires a dedicated non-root service UID with CAP_NET_ADMIN")
	}
	if _, err := ownedTools(); err != nil {
		return nil, err
	}

	ka := effectiveTCPKeepAlive(keepAlive...)
	var result []Listener
	for _, family := range []struct {
		enabled bool
		network string
		addr    netip.Addr
	}{
		{c.IPv4, "tcp4", netip.IPv4Unspecified()}, {c.IPv6, "tcp6", netip.IPv6Unspecified()},
	} {
		if !family.enabled {
			continue
		}
		lc := net.ListenConfig{Control: linuxsocket.TransparentControl(false, bypassMark)}
		ka.ApplyToListenConfig(&lc)
		listener, err := lc.Listen(context.Background(), family.network, netip.AddrPortFrom(family.addr, c.Port).String())
		if err != nil {
			for _, previous := range result {
				previous.Close()
			}
			return nil, err
		}
		result = append(result, Listener{Listener: listener, KeepAlive: ka, Transparent: true, Destination: func(conn *net.TCPConn) (netip.AddrPort, error) {
			target := conn.LocalAddr().(*net.TCPAddr).AddrPort()
			if !scopeAllows(c, target, "tcp") {
				return netip.AddrPort{}, errors.New("TCP connection is outside capture scope")
			}
			return target, nil
		}})
	}
	return result, nil
}

func scopeAllows(c config.Capture, target netip.AddrPort, network string) bool {
	if target.Port() == 53 {
		if !c.DNSHijack {
			return false
		}
	} else if network == "udp" && !c.UDP || !(isHostScope(c) && len(c.Ports) == 0) && !slices.Contains(c.Ports, target.Port()) {
		return false
	}
	address := target.Addr().Unmap().WithZone("")
	if isHostScope(c) && len(c.CIDRs) == 0 {
		if address.IsUnspecified() || address.IsMulticast() || address == netip.MustParseAddr("255.255.255.255") {
			return false
		}
		if target.Port() != 53 && (address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast()) {
			return false
		}
		return address.Is4() && c.IPv4 || address.Is6() && c.IPv6
	}
	for _, prefix := range c.CIDRs {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func Dialer(c config.Capture, keepAlive ...config.TCPKeepAlive) net.Dialer {
	var dialer net.Dialer
	if c.Mode != "" && c.Mode != "off" {
		dialer = linuxsocket.MarkedDialer(bypassMark)
	}
	effectiveTCPKeepAlive(keepAlive...).ApplyToDialer(&dialer)
	return dialer
}
