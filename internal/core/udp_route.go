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
	useL2 := routes != nil && (routes.RuleCount() >= udpRouteL2RuleThreshold || routes.HasUDPGeoIPDB())
	return &routeSnapshot{
		cfg:        cfg,
		routes:     routes,
		generation: generation,
		udpPlans:   plans,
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

type udpRouteEntry struct {
	target netip.AddrPort
	route  *session.Route
}

type udpRouteSet struct {
	entries [udpRouteL2Ways]udpRouteEntry
	nextWay uint8
}

// udpRouteLookup is a goroutine-private UDP route resolver with a single atomic snapshot load,
// an L1 most-recent target slot, and an on-demand 256-set x 2-way L2 cache.
type udpRouteLookup struct {
	state      *state
	mode       udpCacheMode
	seed       maphash.Seed
	snap       *routeSnapshot
	lastTarget netip.AddrPort
	lastRoute  *session.Route
	l2         *[udpRouteL2Sets]udpRouteSet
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

func (l *udpRouteLookup) Resolve(target netip.AddrPort) (*session.Route, error) {
	// Normalize IPv4-mapped IPv6 addresses while preserving IPv6 zone semantics.
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())

	snap := l.state.loadSnapshot()
	useL2 := l.enableL2(snap)
	if snap != l.snap {
		l.snap = snap
		l.lastTarget = netip.AddrPort{}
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
		return l.state.selectUDPFromSnapshot(snap, target)
	}

	// L1: most recent successful UDP target.
	if l.lastRoute != nil && l.lastTarget == target {
		return l.lastRoute, nil
	}

	// L2: 256-set x 2-way seeded hash table (allocated on demand when enabled).
	var setIdx uint64
	if useL2 {
		setIdx = hashUDPTarget(l.seed, target) & (udpRouteL2Sets - 1)
		if l.l2 != nil {
			set := &l.l2[setIdx]
			if set.entries[0].route != nil && set.entries[0].target == target {
				route := set.entries[0].route
				set.nextWay = 1
				l.lastTarget = target
				l.lastRoute = route
				return route, nil
			}
			if set.entries[1].route != nil && set.entries[1].target == target {
				route := set.entries[1].route
				set.nextWay = 0
				l.lastTarget = target
				l.lastRoute = route
				return route, nil
			}
		}
	}

	route, err := l.state.selectUDPFromSnapshot(snap, target)
	if err != nil {
		// Cache only successful UDP route selections.
		return nil, err
	}

	l.lastTarget = target
	l.lastRoute = route
	if useL2 {
		if l.l2 == nil {
			l.l2 = new([udpRouteL2Sets]udpRouteSet)
		}
		set := &l.l2[setIdx]
		way := set.nextWay & 1
		set.entries[way] = udpRouteEntry{target: target, route: route}
		set.nextWay = way ^ 1
	}
	return route, nil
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
