package windivert

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/outbound"
	"proxy.local/m0/internal/systemdns"
)

var ErrUpstreamUnavailable = errors.New("local upstream is not ready")

type upstreamBypass struct {
	upstreams []outbound.LocalUpstream
	dnsRelays []netip.AddrPort
}

type upstreamOwners map[uint32]struct{}

func discoverUpstreamBypass(outbounds map[string]config.Outbound, resolver *net.Resolver) (upstreamBypass, error) {
	local, err := outbound.InterfaceAddresses()
	if err != nil {
		return upstreamBypass{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	upstreams, err := local.LocalUpstreams(ctx, resolver, outbounds, false)
	if err != nil {
		return upstreamBypass{}, err
	}
	bypass := upstreamBypass{upstreams: upstreams}
	servers, err := systemdns.Discover(ctx)
	if err == nil {
		for _, server := range servers {
			ip := server.Address.Addr().Unmap().WithZone("")
			endpoint := netip.AddrPortFrom(ip, server.Address.Port())
			if local.Contains(ip) && !slices.Contains(bypass.dnsRelays, endpoint) {
				bypass.dnsRelays = append(bypass.dnsRelays, endpoint)
			}
		}
	}
	return bypass, nil
}

// Keep every candidate in the refresh set, even if one address currently lacks
// a listener. Only owners confirmed by a complete OS lookup are exempted.
func (b upstreamBypass) owners(lookup func(packet) (uint32, bool), self uint32) (upstreamOwners, error) {
	var owners upstreamOwners
	add := func(pid uint32) {
		if owners == nil {
			owners = make(upstreamOwners)
		}
		owners[pid] = struct{}{}
	}
	for _, upstream := range b.upstreams {
		ready := false
		for _, endpoint := range upstream.Endpoints {
			pid, valid := lookup(packet{source: endpoint, protocol: 6})
			if !valid {
				return nil, fmt.Errorf("%w: upstream %s listener owner could not be identified", ErrUpstreamUnavailable, endpoint)
			}
			if pid == self {
				return nil, fmt.Errorf("upstream %s points to this proxy process", endpoint)
			}
			if pid != 0 {
				ready = true
				add(pid)
			}
		}
		if !ready {
			return nil, fmt.Errorf("%w: %s has no listening process", ErrUpstreamUnavailable, upstream.Name)
		}
	}
	for _, endpoint := range b.dnsRelays {
		pid, valid := lookup(packet{source: endpoint, protocol: 17})
		if !valid || pid == 0 {
			return nil, fmt.Errorf("%w: local system DNS relay %s", ErrUpstreamUnavailable, endpoint)
		}
		if pid != self {
			add(pid)
		}
	}
	return owners, nil
}

func (g *Capture) refreshUpstreamOwners(lookup func(packet) (uint32, bool), self uint32) error {
	owners, err := g.upstreamCandidates.owners(lookup, self)
	if err != nil {
		return err
	}
	if len(owners) == 0 {
		g.upstreamPIDs.Store(nil)
	} else {
		g.upstreamPIDs.Store(&owners)
	}
	return nil
}
