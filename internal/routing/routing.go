package routing

import (
	"fmt"

	"net/netip"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/geoipdat"
)

type Table struct {
	rules []config.Rule
	db    map[string]*geoipdat.Set
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
}

func Open(cfg config.Routing) (*Table, error) {
	table := &Table{rules: cfg.Rules}
	if cfg.GeoIPDB == "" {
		return table, nil
	}
	var codes []string
	for _, rule := range cfg.Rules {
		if rule.GeoIP != "" && rule.GeoIP != "private" {
			codes = append(codes, rule.GeoIP)
		}
	}
	var err error
	table.db, err = geoipdat.Load(cfg.GeoIPDB, codes)
	if err != nil {
		return nil, err
	}
	return table, nil
}
func (t *Table) Close() {}

// UDPKeyMode describes the minimal target dimensions that can affect UDP route selection
// across all reachable UDP-applicable rules in a Table.
type UDPKeyMode uint8

const (
	// UDPKeyFull requires the full normalized target (IP, zone, and port).
	UDPKeyFull UDPKeyMode = iota
	// UDPKeyFixed means every UDP target resolves to FixedOutbound unconditionally.
	UDPKeyFixed
	// UDPKeyIP means reachable UDP rules depend only on IP (CIDR/GeoIP/private), not port.
	UDPKeyIP
	// UDPKeyPort means reachable UDP rules depend only on destination port, not IP.
	UDPKeyPort
)

// UDPProfile summarizes the compiled dependency analysis of reachable UDP rules.
type UDPProfile struct {
	Mode          UDPKeyMode
	FixedOutbound string
	Reachable     int
	HasGeoIPDB    bool
}

// RuleCount returns the total number of routing rules evaluated by Select.
func (t *Table) RuleCount() int {
	if t == nil {
		return 0
	}
	return len(t.rules)
}

// UDPProfile analyzes reachable UDP rules in evaluation order, skipping TCP-only rules
// and stopping at the first unconditional UDP rule. Only compiled match fields are inspected.
func (t *Table) UDPProfile() UDPProfile {
	if t == nil {
		return UDPProfile{Mode: UDPKeyFull}
	}
	var (
		usesIP           bool
		usesPort         bool
		hasGeoIPDB       bool
		hasUnconditional bool
		reachable        int
		singleOutbound   string
		sameOutbound     = true
	)
	for _, r := range t.rules {
		if r.Network != "" && r.Network != "udp" {
			continue
		}
		reachable++
		if reachable == 1 {
			singleOutbound = r.Outbound
		} else if r.Outbound != singleOutbound {
			sameOutbound = false
		}
		ruleUsesIP := r.CIDR.IsValid() || r.GeoIP != ""
		ruleUsesPort := r.PortFirst != 0
		if r.GeoIP != "" && r.GeoIP != "private" && t.db != nil && t.db[r.GeoIP] != nil {
			hasGeoIPDB = true
		}
		if !ruleUsesIP && !ruleUsesPort {
			hasUnconditional = true
			break
		}
		if ruleUsesIP {
			usesIP = true
		}
		if ruleUsesPort {
			usesPort = true
		}
	}
	if reachable == 0 {
		return UDPProfile{Mode: UDPKeyFull}
	}
	if hasUnconditional && sameOutbound {
		return UDPProfile{
			Mode:          UDPKeyFixed,
			FixedOutbound: singleOutbound,
			Reachable:     reachable,
			HasGeoIPDB:    hasGeoIPDB,
		}
	}
	mode := UDPKeyFull
	switch {
	case usesIP && !usesPort:
		mode = UDPKeyIP
	case !usesIP && usesPort:
		mode = UDPKeyPort
	}
	return UDPProfile{
		Mode:       mode,
		Reachable:  reachable,
		HasGeoIPDB: hasGeoIPDB,
	}
}

// HasUDPGeoIPDB reports whether any reachable UDP-applicable rule uses a loaded GeoIP database
// (excluding the built-in prefix-only "private" matcher).
func (t *Table) HasUDPGeoIPDB() bool {
	return t.UDPProfile().HasGeoIPDB
}
func (t *Table) Select(target netip.AddrPort, network string) (string, error) {
	ip := target.Addr().Unmap().WithZone("")

	for _, r := range t.rules {
		if r.Network != "" && r.Network != network {
			continue
		}
		if r.CIDR.IsValid() && !r.CIDR.Contains(ip) {
			continue
		}
		if r.PortFirst != 0 && (target.Port() < r.PortFirst || target.Port() > r.PortLast) {
			continue
		}
		switch r.GeoIP {
		case "":
		case "private":
			if !private(ip) {
				continue
			}
		default:
			if set := t.db[r.GeoIP]; set == nil || !set.Match(ip) {
				continue
			}
		}
		return r.Outbound, nil
	}
	return "", fmt.Errorf("no route for %s", target)
}

func private(ip netip.Addr) bool {
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, prefix := range privatePrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
