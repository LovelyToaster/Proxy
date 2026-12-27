package config

import (
	"net"
	"net/netip"
	"regexp"
	"time"
)

type Config struct {
	Version   int                 `yaml:"version"`
	Log       string              `yaml:"log"`
	Network   Network             `yaml:"network"`
	Capture   Capture             `yaml:"capture"`
	Listeners []Listener          `yaml:"listeners"`
	Outbounds map[string]Outbound `yaml:"outbounds"`
	Routing   Routing             `yaml:"routing"`
	DNS       DNS                 `yaml:"dns"`
	Geo       Geo                 `yaml:"geo"`
	Service   Service             `yaml:"service"`
	Web       Web                 `yaml:"web"`
	Stats     Stats               `yaml:"stats"`
	Update    Update              `yaml:"update"`
}

const (
	DefaultUpdateRepo    = "LovelyToaster/Proxy"
	DefaultUpdateChannel = "stable"
)

type Update struct {
	Repo    string `yaml:"repo"`
	BaseURL string `yaml:"base_url"`
	Channel string `yaml:"channel"`
}

type Web struct {
	Enabled bool   `yaml:"enabled"`
	Listen  string `yaml:"listen"`
}

type Service struct {
	Autostart   bool   `yaml:"autostart"`
	StatusGroup string `yaml:"status_group"`
}

const (
	DefaultIdleTimeout          = time.Hour
	DefaultMaxConnections       = 1024
	DefaultMaxUDPSessions       = 1024
	DefaultIPv6FallbackDelay    = 300 * time.Millisecond
	DefaultTCPKeepAliveIdle     = 2 * time.Hour
	DefaultTCPKeepAliveInterval = 75 * time.Second
	DefaultTCPKeepAliveCount    = 9
)

type TCPKeepAlive struct {
	Enabled  *bool         `yaml:"enabled"`
	Idle     time.Duration `yaml:"idle"`
	Interval time.Duration `yaml:"interval"`
	Count    int           `yaml:"count"`
}

func (k TCPKeepAlive) IsEnabled() bool {
	return k.Enabled == nil || *k.Enabled
}

func (k TCPKeepAlive) EffectiveIdle() time.Duration {
	if k.Idle <= 0 {
		return DefaultTCPKeepAliveIdle
	}
	return k.Idle
}

func (k TCPKeepAlive) EffectiveInterval() time.Duration {
	if k.Interval <= 0 {
		return DefaultTCPKeepAliveInterval
	}
	return k.Interval
}

func (k TCPKeepAlive) EffectiveCount() int {
	if k.Count <= 0 {
		return DefaultTCPKeepAliveCount
	}
	return k.Count
}

func (k TCPKeepAlive) Equal(other TCPKeepAlive) bool {
	if k.IsEnabled() != other.IsEnabled() {
		return false
	}
	if !k.IsEnabled() {
		return true
	}
	return k.EffectiveIdle() == other.EffectiveIdle() &&
		k.EffectiveInterval() == other.EffectiveInterval() &&
		k.EffectiveCount() == other.EffectiveCount()
}

func (k TCPKeepAlive) KeepAliveConfig() net.KeepAliveConfig {
	if !k.IsEnabled() {
		return net.KeepAliveConfig{Enable: false}
	}
	return net.KeepAliveConfig{
		Enable:   true,
		Idle:     k.EffectiveIdle(),
		Interval: k.EffectiveInterval(),
		Count:    k.EffectiveCount(),
	}
}

func (k TCPKeepAlive) ApplyToListenConfig(lc *net.ListenConfig) {
	if !k.IsEnabled() {
		lc.KeepAlive = -1
		lc.KeepAliveConfig = net.KeepAliveConfig{}
		return
	}
	lc.KeepAlive = 0
	lc.KeepAliveConfig = k.KeepAliveConfig()
}

func (k TCPKeepAlive) ApplyToDialer(d *net.Dialer) {
	if !k.IsEnabled() {
		d.KeepAlive = -1
		d.KeepAliveConfig = net.KeepAliveConfig{}
		return
	}
	d.KeepAlive = 0
	d.KeepAliveConfig = k.KeepAliveConfig()
}

func (k TCPKeepAlive) ApplyToConn(conn *net.TCPConn) error {
	if !k.IsEnabled() {
		return conn.SetKeepAlive(false)
	}
	return conn.SetKeepAliveConfig(k.KeepAliveConfig())
}

type Network struct {
	ConnectTimeout    time.Duration `yaml:"connect_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	MaxConnections    int           `yaml:"max_connections"`
	UDPTimeout        time.Duration `yaml:"udp_timeout"`
	MaxUDPSessions    int           `yaml:"max_udp_sessions"`
	IPv6Fallback      *bool         `yaml:"ipv6_fallback"`
	IPv6FallbackDelay time.Duration `yaml:"ipv6_fallback_delay"`
	TCPKeepAlive      TCPKeepAlive  `yaml:"tcp_keepalive"`
}

func (n Network) IsIPv6FallbackEnabled() bool {
	if n.IPv6Fallback == nil {
		return true
	}
	return *n.IPv6Fallback
}

func (n Network) EffectiveIPv6FallbackDelay() time.Duration {
	if n.IPv6FallbackDelay <= 0 {
		return DefaultIPv6FallbackDelay
	}
	return n.IPv6FallbackDelay
}

type Capture struct {
	Mode                string         `yaml:"mode"`
	Scope               string         `yaml:"scope"`
	IPv4                bool           `yaml:"ipv4"`
	IPv6                bool           `yaml:"ipv6"`
	Port                uint16         `yaml:"port"`
	CIDRs               []netip.Prefix `yaml:"cidrs"`
	Ports               []uint16       `yaml:"ports"`
	Interfaces          []string       `yaml:"interfaces"`
	Namespace           string         `yaml:"namespace"`
	UDP                 bool           `yaml:"udp"`
	DNSHijack           bool           `yaml:"-"`
	WindowsApplication  string         `yaml:"windows_application"`
	ExcludeApplications []string       `yaml:"exclude_applications"`
}

type Listener struct {
	Address netip.AddrPort `yaml:"address"`
	Target  netip.AddrPort `yaml:"target"`
	Network string         `yaml:"network"`
}

type Outbound struct {
	Type        string `yaml:"type"`
	Address     string `yaml:"address"`
	Username    string `yaml:"username"`
	Password    string `yaml:"password"`
	UDP         bool   `yaml:"udp"`
	UDPFallback string `yaml:"udp_fallback"`
}

type Routing struct {
	GeoIPDB string `yaml:"geoip_db"`
	Rules   []Rule `yaml:"rules"`
}

type Rule struct {
	CIDR      netip.Prefix `yaml:"cidr"`
	GeoIP     string       `yaml:"geoip"`
	Port      string       `yaml:"port"`
	Network   string       `yaml:"network"`
	Outbound  string       `yaml:"outbound"`
	PortFirst uint16       `yaml:"-"`
	PortLast  uint16       `yaml:"-"`
}

func (r Rule) Default() bool {
	return !r.CIDR.IsValid() && r.GeoIP == "" && r.Port == "" && r.Network == ""
}

var (
	windowsAppPath = regexp.MustCompile(`(?i)^[a-z]:[\\/].+\.exe$`)
	interfaceName  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	namespaceID    = regexp.MustCompile(`^net:\[[0-9]+\]$`)
	countryCode    = regexp.MustCompile(`^[A-Z]{2}$`)
)
