package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

func Load(path string) (Config, error) {
	data, err := readConfig(path)
	if err != nil {
		return Config{}, err
	}
	return decodeConfig(path, data)
}

func decodeConfig(path string, data []byte) (Config, error) {
	cfg := Config{
		Version: 1,
		Log:     "info",
		Network: Network{
			ConnectTimeout:    10 * time.Second,
			IdleTimeout:       DefaultIdleTimeout,
			MaxConnections:    DefaultMaxConnections,
			UDPTimeout:        60 * time.Second,
			MaxUDPSessions:    DefaultMaxUDPSessions,
			IPv6FallbackDelay: DefaultIPv6FallbackDelay,
			TCPKeepAlive: TCPKeepAlive{
				Idle:     DefaultTCPKeepAliveIdle,
				Interval: DefaultTCPKeepAliveInterval,
				Count:    DefaultTCPKeepAliveCount,
			},
		},
		Capture: Capture{Mode: "off", IPv4: true, IPv6: true, Port: 15080},
		DNS:     DNS{Listen: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:15353"), netip.MustParseAddrPort("[::1]:15353")}, Timeout: 4 * time.Second, Cache: DNSCache{Enabled: true, MaxEntries: 4096, Algorithm: "arc", NegativeTTL: 60 * time.Second, Stale: DNSCacheStale{StaleTTL: 24 * time.Hour, ServeTTL: 5 * time.Second}, Persist: DNSCachePersist{File: "data/dns_cache.dat", SyncInterval: time.Hour}}},
		Geo:     Geo{GeoIP: DataSource{URL: DefaultGeoIPURL}, GeoSite: DataSource{URL: DefaultGeoSiteURL}},
		Stats: Stats{
			Persist: StatsPersist{
				File:          DefaultStatsPersistFile,
				RetentionDays: DefaultStatsPersistRetentionDays,
				SyncInterval:  DefaultStatsPersistSyncInterval,
			},
		},
		Update: Update{Repo: DefaultUpdateRepo, Channel: DefaultUpdateChannel},
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return Config{}, errors.New("configuration must contain one YAML document")
	}
	if cfg.DNS.Cache.Algorithm == "" {
		cfg.DNS.Cache.Algorithm = "arc"
	}
	if cfg.DNS.Cache.Stale.StaleTTL == 0 {
		cfg.DNS.Cache.Stale.StaleTTL = 24 * time.Hour
	}
	if cfg.DNS.Cache.Stale.ServeTTL == 0 {
		cfg.DNS.Cache.Stale.ServeTTL = 5 * time.Second
	}
	if cfg.DNS.Cache.Persist.File == "" {
		cfg.DNS.Cache.Persist.File = "data/dns_cache.dat"
	}
	if cfg.DNS.Cache.Persist.SyncInterval < 0 {
		cfg.DNS.Cache.Persist.SyncInterval = 0
	}
	if cfg.DNS.Hijack != nil {
		cfg.Capture.DNSHijack = *cfg.DNS.Hijack
	}
	if cfg.Routing.GeoIPDB == "" {
		for _, rule := range cfg.Routing.Rules {
			if rule.GeoIP != "" && !strings.EqualFold(rule.GeoIP, "private") {
				cfg.Routing.GeoIPDB = "data/geoip.dat"
				break
			}
		}
	}
	if cfg.DNS.GeoSiteFile == "" {
		for _, rule := range cfg.DNS.Rules {
			if rule.GeoSite != "" {
				cfg.DNS.GeoSiteFile = "data/geosite.dat"
				break
			}
		}
	}
	if cfg.Routing.GeoIPDB != "" && !filepath.IsAbs(cfg.Routing.GeoIPDB) {
		cfg.Routing.GeoIPDB = filepath.Join(filepath.Dir(path), cfg.Routing.GeoIPDB)
	}
	cfg.DNS.resolvePaths(filepath.Dir(path))
	cfg.Stats.resolvePaths(filepath.Dir(path))
	if cfg.Web.Listen != "" {
		cfg.Web.Enabled = true
	} else if cfg.Web.Enabled {
		cfg.Web.Listen = "127.0.0.1:9100"
	}
	return cfg, cfg.validate()
}

// Capture intent selects the native backend when mode is omitted or auto.
// An explicit mode (including off) always keeps its original meaning.
func (c *Capture) UnmarshalYAML(node *yaml.Node) error {
	type plain Capture
	value := plain(*c)
	known := make(map[string]bool)
	typ := reflect.TypeOf(value)
	for i := 0; i < typ.NumField(); i++ {
		known[typ.Field(i).Tag.Get("yaml")] = true
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !known[node.Content[i].Value] {
			return fmt.Errorf("unknown capture field %q", node.Content[i].Value)
		}
	}
	if err := node.Decode(&value); err != nil {
		return err
	}
	modeSet := false
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == "mode" {
			modeSet = true
		}
	}
	if value.Mode == "auto" || !modeSet && (value.Scope != "" || value.WindowsApplication != "" || value.Namespace != "" || len(value.Interfaces) > 0) {
		resolved, err := nativeCaptureMode(Capture(value), runtime.GOOS)
		if err != nil {
			return err
		}
		value.Mode = resolved
	}
	*c = Capture(value)
	return nil
}

func nativeCaptureMode(c Capture, platform string) (string, error) {
	switch platform {
	case "windows":
		if c.Namespace != "" {
			return "", errors.New("Linux namespace capture option is unavailable on Windows")
		}
		if len(c.Interfaces) != 0 && c.Scope != "gateway" {
			return "", errors.New("capture.interfaces is only supported for gateway scope on Windows")
		}
		return "windivert", nil
	case "linux":
		if c.Scope == "application" || c.WindowsApplication != "" || len(c.ExcludeApplications) != 0 {
			return "", errors.New("Windows application capture options are unavailable on Linux")
		}
		if c.Scope == "gateway" || len(c.Interfaces) > 0 {
			return "gateway", nil
		}
		return "local", nil
	default:
		return "", fmt.Errorf("automatic capture is unsupported on %s", platform)
	}
}
