package outbound

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"

	"proxy.local/m0/internal/config"
)

type LocalAddresses map[netip.Addr]struct{}

func InterfaceAddresses() (LocalAddresses, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	local := make(LocalAddresses, len(addrs))
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			local[prefix.Addr().Unmap()] = struct{}{}
		}
	}
	return local, nil
}

func (local LocalAddresses) Contains(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	_, found := local[ip]
	return ip.IsLoopback() || found
}

type LocalUpstream struct {
	Name      string
	Endpoints []netip.AddrPort
}

// LocalUpstreams keeps candidates grouped by outbound so the capture guard can
// distinguish an unavailable outbound from a hostname with one idle address.
func (local LocalAddresses) LocalUpstreams(ctx context.Context, resolver *net.Resolver, outbounds map[string]config.Outbound, rejectMixed bool) ([]LocalUpstream, error) {
	var result []LocalUpstream
	for name, out := range outbounds {
		if out.Type == "direct" {
			continue
		}
		host, portText, err := net.SplitHostPort(out.Address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("invalid upstream port: %s", name)
		}
		ips := []netip.Addr(nil)
		if ip, err := netip.ParseAddr(host); err == nil {
			ips = []netip.Addr{ip}
		} else {
			ips, err = resolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolve upstream %s: %w", name, err)
			}
		}
		group := LocalUpstream{Name: name}
		remote := false
		for _, ip := range ips {
			ip = ip.Unmap().WithZone("")
			if !local.Contains(ip) {
				remote = true
				continue
			}
			endpoint := netip.AddrPortFrom(ip, uint16(port))
			if !slices.Contains(group.Endpoints, endpoint) {
				group.Endpoints = append(group.Endpoints, endpoint)
			}
		}
		if len(group.Endpoints) == 0 {
			continue
		}
		if rejectMixed && remote {
			return nil, fmt.Errorf("upstream %s resolves to mixed local/remote addresses; use an explicit address", name)
		}
		result = append(result, group)
	}
	return result, nil
}
