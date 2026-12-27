package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func (c *Config) validate() error {
	if c.Version != 1 {
		return errors.New("version must be 1")
	}
	c.Log = strings.ToLower(strings.TrimSpace(c.Log))
	if c.Log == "" {
		c.Log = "info"
	}
	switch c.Log {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("invalid log level %q: expected debug, info, warn, or error", c.Log)
	}
	if c.Service.StatusGroup != "" && !regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`).MatchString(c.Service.StatusGroup) {
		return errors.New("invalid service.status_group")
	}
	if c.Network.ConnectTimeout <= 0 || c.Network.ConnectTimeout > time.Minute ||
		c.Network.IdleTimeout < 0 || c.Network.MaxConnections < 1 || c.Network.MaxConnections > 16384 {
		return errors.New("invalid network timeouts or connection limit")
	}
	if c.Network.UDPTimeout <= 0 || c.Network.UDPTimeout > 24*time.Hour || c.Network.MaxUDPSessions < 1 || c.Network.MaxUDPSessions > 16384 {
		return errors.New("invalid UDP timeout or session limit")
	}
	if c.Network.TCPKeepAlive.Idle < 0 || c.Network.TCPKeepAlive.Interval < 0 || c.Network.TCPKeepAlive.Count < 0 {
		return errors.New("invalid network tcp_keepalive: idle, interval and count cannot be negative")
	}
	if c.Network.TCPKeepAlive.IsEnabled() {
		if c.Network.TCPKeepAlive.Idle < time.Second || c.Network.TCPKeepAlive.Idle > 24*time.Hour ||
			c.Network.TCPKeepAlive.Interval < time.Second || c.Network.TCPKeepAlive.Interval > 24*time.Hour ||
			c.Network.TCPKeepAlive.Count < 1 || c.Network.TCPKeepAlive.Count > 100 {
			return errors.New("invalid network tcp_keepalive: idle/interval must be between 1s and 24h, count between 1 and 100")
		}
	}
	if c.Network.IPv6FallbackDelay < 0 {
		return errors.New("invalid network ipv6_fallback_delay")
	}
	if c.Network.IsIPv6FallbackEnabled() && (c.Network.IPv6FallbackDelay <= 0 || c.Network.IPv6FallbackDelay >= c.Network.ConnectTimeout) {
		return errors.New("invalid network ipv6_fallback_delay: must be > 0 and < connect_timeout")
	}
	if err := ValidateCapture(c.Capture); err != nil {
		return err
	}
	if c.Web.Enabled {
		if c.Web.Listen == "" {
			return errors.New("web.listen cannot be empty when web is enabled")
		}
		ap, err := netip.ParseAddrPort(c.Web.Listen)
		if err != nil {
			return fmt.Errorf("invalid web.listen address: %w", err)
		}
		if ap.Port() == 0 {
			return errors.New("invalid web.listen port")
		}
		if c.Capture.Mode != "off" && ap.Port() == c.Capture.Port {
			return errors.New("web.listen overlaps the capture port")
		}
	}
	for i := range c.Listeners {
		if c.Listeners[i].Network == "" {
			c.Listeners[i].Network = "tcp"
		}
	}
	for i, l := range c.Listeners {
		if l.Network != "tcp" && l.Network != "udp" {
			return fmt.Errorf("listeners[%d]: expected tcp or udp", i)
		}
		if !l.Address.Addr().IsLoopback() || l.Address.Port() == 0 || !l.Target.IsValid() ||
			l.Target.Addr().IsUnspecified() || l.Target.Port() == 0 {
			return fmt.Errorf("listeners[%d]: expected a loopback address and a concrete target", i)
		}
		if c.Capture.Mode != "off" && l.Address.Port() == c.Capture.Port {
			return fmt.Errorf("listeners[%d]: address overlaps the capture port", i)
		}
		for _, other := range c.Listeners {
			if other.Network == l.Network && other.Address == l.Target {
				return fmt.Errorf("listeners[%d]: target is another listener", i)
			}
		}
	}
	for name, o := range c.Outbounds {
		if strings.TrimSpace(name) == "" {
			return errors.New("outbound names cannot be empty")
		}
		if err := o.validate(); err != nil {
			return fmt.Errorf("outbounds.%s: %w", name, err)
		}
		if o.UDPFallback != "" {
			fallback := c.Outbounds[o.UDPFallback]
			if o.Type != "http" || !(fallback.Type == "direct" || fallback.Type == "socks5" && fallback.UDP) {
				return fmt.Errorf("outbounds.%s: udp_fallback requires a direct or UDP-enabled socks5 outbound", name)
			}
		}
	}
	if len(c.Routing.Rules) == 0 {
		return errors.New("routing.rules requires a final default")
	}
	for i := range c.Routing.Rules {
		r := &c.Routing.Rules[i]
		if _, ok := c.Outbounds[r.Outbound]; !ok {
			return fmt.Errorf("routing.rules[%d]: unknown outbound", i)
		}
		if r.Default() != (i == len(c.Routing.Rules)-1) {
			return errors.New("routing.rules requires exactly one default as its final entry")
		}
		if r.Network != "" && r.Network != "tcp" && r.Network != "udp" {
			return fmt.Errorf("routing.rules[%d]: network must be tcp or udp", i)
		}
		if r.CIDR.IsValid() && r.CIDR.Addr().Is4In6() {
			return fmt.Errorf("routing.rules[%d]: use a native IPv4 prefix", i)
		}
		r.CIDR = r.CIDR.Masked()
		if r.Port != "" {
			first, last, err := portRange(r.Port)
			if err != nil {
				return fmt.Errorf("routing.rules[%d]: %w", i, err)
			}
			r.PortFirst, r.PortLast = first, last
		}
		if r.GeoIP != "" && !strings.EqualFold(r.GeoIP, "private") {
			r.GeoIP = strings.ToUpper(r.GeoIP)
			if !countryCode.MatchString(r.GeoIP) || c.Routing.GeoIPDB == "" {
				return fmt.Errorf("routing.rules[%d]: GeoIP country requires a two-letter code and routing.geoip_db", i)
			}
		} else {
			r.GeoIP = strings.ToLower(r.GeoIP)
		}
	}
	if err := c.DNS.validate(c.Capture, c.Listeners); err != nil {
		return err
	}
	for name, up := range c.DNS.Upstreams {
		if up.Outbound != "" {
			if _, ok := c.Outbounds[up.Outbound]; !ok {
				return fmt.Errorf("dns.upstreams.%s: unknown outbound", name)
			}
			if up.Type != "doh" {
				return fmt.Errorf("dns.upstreams.%s: outbound is supported for doh only", name)
			}
		}
	}
	if err := c.Geo.validate(); err != nil {
		return err
	}
	if err := c.Stats.validate(); err != nil {
		return err
	}
	return c.Update.validate()
}

func (o Outbound) validate() error {
	if o.UDP && o.Type != "socks5" {
		return errors.New("udp applies to SOCKS5 only")
	}
	switch o.Type {
	case "direct":
		if o.Address != "" || o.Username != "" || o.Password != "" {
			return errors.New("direct does not accept proxy parameters")
		}
		return nil
	case "socks5", "http":
	default:
		return errors.New("type must be direct, socks5 or http")
	}
	host, port, err := net.SplitHostPort(o.Address)
	if err != nil || host == "" || strings.ContainsAny(host, " \t\r\n") {
		return errors.New("proxy address must contain a host and numeric port")
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return errors.New("invalid proxy port")
	}
	if (o.Username == "") != (o.Password == "") {
		return errors.New("both username and password are required for authentication")
	}
	if o.Type == "socks5" && (len(o.Username) > 255 || len(o.Password) > 255) {
		return errors.New("SOCKS5 credentials exceed 255 bytes")
	}
	if o.Type == "http" && strings.Contains(o.Username, ":") {
		return errors.New("HTTP Basic username cannot contain a colon")
	}
	return nil
}

func portRange(value string) (uint16, uint16, error) {
	first, last, ranged := strings.Cut(value, "-")
	if !ranged {
		last = first
	}
	start, err1 := strconv.ParseUint(first, 10, 16)
	end, err2 := strconv.ParseUint(last, 10, 16)
	if err1 != nil || err2 != nil || start == 0 || end < start {
		return 0, 0, fmt.Errorf("invalid port or range %q", value)
	}
	return uint16(start), uint16(end), nil
}
