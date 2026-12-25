package core

import (
	"encoding/binary"
	"hash/maphash"
	"net/netip"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
)

const (
	udpRouteL2RuleThreshold = 8
	udpRouteL2Sets          = 256
	udpRouteL2Ways          = 2
)

type udpCacheMode uint8

const (
	udpCacheAuto udpCacheMode = iota
	udpCacheTemplateOnly
	udpCacheL1Only
	udpCacheL1L2
)

// buildRouteSnapshot constructs an immutable routing snapshot with prebuilt read-only
// UDP outbound templates bound to the same-generation DNS resolver and platform dialer.
func (s *state) buildRouteSnapshot(cfg config.Config, routes *routing.Table, generation uint64) *routeSnapshot {
	dialer := s.dns.Dialer(capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive))
	plans := make(map[string]*session.Route, len(cfg.Outbounds))
	for selected, proxy := range cfg.Outbounds {
		name := selected
		actual := proxy
		if actual.Type == "http" && actual.UDPFallback != "" {
			name = actual.UDPFallback
			actual = cfg.Outbounds[name]
		}
		plans[selected] = &session.Route{
			Selected:   selected,
			Generation: generation,
			Name:       name,
			Outbound:   actual,
			Dialer:     dialer,
			Network:    cfg.Network,
		}
	}
	var (
		keyMode = routing.UDPKeyFull
		fixed   *session.Route
		useL2   bool
	)
	if routes != nil {
		profile := routes.UDPProfile()
		keyMode = profile.Mode
		if keyMode == routing.UDPKeyFixed {
			if plan := plans[profile.FixedOutbound]; plan != nil {
				fixed = plan
			} else {
				// Preserve original error / fallback path if fixed outbound has no template.
				keyMode = routing.UDPKeyFull
			}
		}
		if keyMode != routing.UDPKeyFixed {
			useL2 = profile.Reachable >= udpRouteL2RuleThreshold || profile.HasGeoIPDB
		}
	}
	return &routeSnapshot{
		cfg:        cfg,
		routes:     routes,
		generation: generation,
		udpPlans:   plans,
		udpKeyMode: keyMode,
		udpFixed:   fixed,
		useUDPL2:   useL2,
	}
}

func (s *state) loadSnapshot() *routeSnapshot {
	if ptr := s.snap.Load(); ptr != nil {
		return ptr
	}
	s.mu.Lock()
	cfg, routes, generation := s.cfg, s.routes, s.generation
	s.mu.Unlock()
	return s.buildRouteSnapshot(cfg, routes, generation)
}

func (s *state) snapshot() routeSnapshot {
	return *s.loadSnapshot()
}

func (s *state) selectUDPFromSnapshot(snap *routeSnapshot, target netip.AddrPort) (*session.Route, error) {
	name, err := snap.routes.Select(target, "udp")
	if err != nil {
		return nil, err
	}
	if plan := snap.udpPlans[name]; plan != nil {
		return plan, nil
	}
	// Fallback for synthetic test snapshots that did not prebuild udpPlans.
	selected := name
	proxy := snap.cfg.Outbounds[name]
	if proxy.Type == "http" && proxy.UDPFallback != "" {
		name = proxy.UDPFallback
		proxy = snap.cfg.Outbounds[name]
	}
	return &session.Route{
		Selected:   selected,
		Generation: snap.generation,
		Name:       name,
		Outbound:   proxy,
		Dialer:     s.dns.Dialer(capture.Dialer(snap.cfg.Capture, snap.cfg.Network.TCPKeepAlive)),
		Network:    snap.cfg.Network,
	}, nil
}

func (s *state) resolveUDP(target netip.AddrPort) (session.Route, error) {
	snap := s.loadSnapshot()
	plan, err := s.selectUDPFromSnapshot(snap, target)
	if err != nil {
		return session.Route{}, err
	}
	return *plan, nil
}

type udpLookupStats struct {
	fixedHits   uint64
	l1Hits      uint64
	l2Hits      uint64
	selectCalls uint64
}

type udpRouteEntry struct {
	key   netip.AddrPort
	route *session.Route
}

type udpRouteSet struct {
	entries [udpRouteL2Ways]udpRouteEntry
	nextWay uint8
}

// udpRouteLookup is a goroutine-private UDP route resolver with a single atomic snapshot load,
// an L1 most-recent key slot, and an on-demand 256-set x 2-way L2 cache.
type udpRouteLookup struct {
	state     *state
	mode      udpCacheMode
	seed      maphash.Seed
	snap      *routeSnapshot
	lastKey   netip.AddrPort
	lastRoute *session.Route
	l2        *[udpRouteL2Sets]udpRouteSet
	stats     *udpLookupStats
}

func (s *state) newUDPLookup() session.RouteLookup {
	return s.newUDPLookupWithMode(udpCacheAuto)
}

func (s *state) newUDPLookupWithMode(mode udpCacheMode) *udpRouteLookup {
	return &udpRouteLookup{
		state: s,
		mode:  mode,
		seed:  maphash.MakeSeed(),
	}
}

func (l *udpRouteLookup) enableL2(snap *routeSnapshot) bool {
	switch l.mode {
	case udpCacheTemplateOnly, udpCacheL1Only:
		return false
	case udpCacheL1L2:
		return true
	default:
		return snap != nil && snap.useUDPL2
	}
}

func udpCacheKey(keyMode routing.UDPKeyMode, cacheMode udpCacheMode, realTarget netip.AddrPort) netip.AddrPort {
	if cacheMode != udpCacheAuto {
		return realTarget
	}
	switch keyMode {
	case routing.UDPKeyIP:
		// Preserve normalized IP and original IPv6 zone; omit port from cache key only.
		return netip.AddrPortFrom(realTarget.Addr(), 0)
	case routing.UDPKeyPort:
		// Cache only by destination port.
		return netip.AddrPortFrom(netip.Addr{}, realTarget.Port())
	default:
		return realTarget
	}
}

func (l *udpRouteLookup) Resolve(target netip.AddrPort) (*session.Route, error) {
	// Normalize IPv4-mapped IPv6 addresses while preserving IPv6 zone semantics.
	realTarget := netip.AddrPortFrom(target.Addr().Unmap(), target.Port())

	snap := l.state.loadSnapshot()
	useL2 := l.enableL2(snap)
	if snap != l.snap {
		l.snap = snap
		l.lastKey = netip.AddrPort{}
		l.lastRoute = nil
		if l.l2 != nil {
			if useL2 {
				clear(l.l2[:])
			} else {
				l.l2 = nil
			}
		}
	}

	if l.mode == udpCacheTemplateOnly {
		if l.stats != nil {
			l.stats.selectCalls++
		}
		return l.state.selectUDPFromSnapshot(snap, realTarget)
	}

	if l.mode == udpCacheAuto && snap.udpKeyMode == routing.UDPKeyFixed && snap.udpFixed != nil {
		if l.stats != nil {
			l.stats.fixedHits++
		}
		return snap.udpFixed, nil
	}

	key := udpCacheKey(snap.udpKeyMode, l.mode, realTarget)

	// L1: most recent successful UDP cache key.
	if l.lastRoute != nil && l.lastKey == key {
		if l.stats != nil {
			l.stats.l1Hits++
		}
		return l.lastRoute, nil
	}

	// L2: 256-set x 2-way seeded hash table (allocated on demand when enabled).
	var setIdx uint64
	if useL2 {
		setIdx = hashUDPKey(l.seed, snap.udpKeyMode, l.mode, key) & (udpRouteL2Sets - 1)
		if l.l2 != nil {
			set := &l.l2[setIdx]
			if set.entries[0].route != nil && set.entries[0].key == key {
				route := set.entries[0].route
				set.nextWay = 1
				l.lastKey = key
				l.lastRoute = route
				if l.stats != nil {
					l.stats.l2Hits++
				}
				return route, nil
			}
			if set.entries[1].route != nil && set.entries[1].key == key {
				route := set.entries[1].route
				set.nextWay = 0
				l.lastKey = key
				l.lastRoute = route
				if l.stats != nil {
					l.stats.l2Hits++
				}
				return route, nil
			}
		}
	}

	if l.stats != nil {
		l.stats.selectCalls++
	}
	// Always pass the real target to routing.Table.Select on miss.
	route, err := l.state.selectUDPFromSnapshot(snap, realTarget)
	if err != nil {
		// Cache only successful UDP route selections.
		return nil, err
	}

	l.lastKey = key
	l.lastRoute = route
	if useL2 {
		if l.l2 == nil {
			l.l2 = new([udpRouteL2Sets]udpRouteSet)
		}
		set := &l.l2[setIdx]
		way := set.nextWay & 1
		set.entries[way] = udpRouteEntry{key: key, route: route}
		set.nextWay = way ^ 1
	}
	return route, nil
}

func hashUDPKey(seed maphash.Seed, keyMode routing.UDPKeyMode, cacheMode udpCacheMode, key netip.AddrPort) uint64 {
	if cacheMode == udpCacheAuto {
		switch keyMode {
		case routing.UDPKeyIP:
			addr := key.Addr()
			if addr.Is4() {
				a4 := addr.As4()
				return maphash.Bytes(seed, a4[:])
			}
			if addr.Zone() == "" {
				a16 := addr.As16()
				return maphash.Bytes(seed, a16[:])
			}
			var h maphash.Hash
			h.SetSeed(seed)
			a16 := addr.As16()
			h.Write(a16[:])
			h.WriteString(addr.Zone())
			return h.Sum64()
		case routing.UDPKeyPort:
			var port [2]byte
			binary.BigEndian.PutUint16(port[:], key.Port())
			return maphash.Bytes(seed, port[:])
		}
	}
	return hashUDPTarget(seed, key)
}

func hashUDPTarget(seed maphash.Seed, ap netip.AddrPort) uint64 {
	addr := ap.Addr()
	if addr.Is4() {
		var buf [6]byte
		a4 := addr.As4()
		copy(buf[:4], a4[:])
		binary.BigEndian.PutUint16(buf[4:], ap.Port())
		return maphash.Bytes(seed, buf[:])
	}
	if z := addr.Zone(); z == "" {
		var buf [18]byte
		a16 := addr.As16()
		copy(buf[:16], a16[:])
		binary.BigEndian.PutUint16(buf[16:], ap.Port())
		return maphash.Bytes(seed, buf[:])
	}
	var h maphash.Hash
	h.SetSeed(seed)
	a16 := addr.As16()
	h.Write(a16[:])
	h.WriteString(addr.Zone())
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], ap.Port())
	h.Write(port[:])
	return h.Sum64()
}
