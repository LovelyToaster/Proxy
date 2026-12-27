package config

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func loadText(t *testing.T, text string) (Config, string, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "proxy.yaml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	return cfg, dir, err
}

const minimalDNS = `outbounds:
  direct: {type: direct}
routing:
  rules:
    - outbound: direct
dns:
  enabled: true
  upstreams:
    local: {type: system}
  rules:
    - upstream: local
`

func TestImplicitNativeCaptureAndDNSHijack(t *testing.T) {
	text := "capture: {scope: global, port: 15090}\n" + strings.Replace(minimalDNS, "dns:\n", "dns:\n  hijack: true\n", 1)
	cfg, _, err := loadText(t, text)
	expected, resolveErr := nativeCaptureMode(Capture{Scope: "global"}, runtime.GOOS)
	if resolveErr != nil {
		t.Skip(resolveErr)
	}
	if err != nil || cfg.Capture.Mode != expected || !cfg.Capture.DNSHijack {
		t.Fatalf("implicit backend/hijack: %+v %v", cfg.Capture, err)
	}
	for _, invalid := range []string{
		strings.Replace(text, "scope: global", "mode: off, scope: global", 1),
		strings.Replace(text, "hijack: true", "hijack: false", 1),
		strings.Replace(text, "scope: global", "scope: global, typo: true", 1),
		"capture: {scope: global, dns_hijack: true}\n" + minimalDNS,
	} {
		if _, _, err := loadText(t, invalid); err == nil {
			t.Fatal("explicit disable or unknown field ignored")
		}
	}
}

func TestLoadDefaultsAndOverrides(t *testing.T) {
	cfg, _, err := loadText(t, minimalDNS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Version != 1 || cfg.DNS.Timeout != 4*time.Second || len(cfg.DNS.Listen) != 2 || cfg.DNS.Listen[0].String() != "127.0.0.1:15353" || !cfg.DNS.Cache.Enabled || cfg.DNS.Cache.MaxEntries != 4096 {
		t.Fatalf("defaults: %+v", cfg.DNS)
	}
	if cfg.Routing.GeoIPDB != "" || cfg.DNS.GeoSiteFile != "" {
		t.Fatal("unused geo database required")
	}
	text := strings.Replace(minimalDNS, "dns:\n", "dns:\n  timeout: 7s\n  listen: ['127.0.0.1:15555']\n  cache: {enabled: false, max_entries: 12}\n", 1)
	cfg, _, err = loadText(t, text)
	if err != nil || cfg.DNS.Timeout != 7*time.Second || cfg.DNS.Cache.Enabled || cfg.DNS.Cache.MaxEntries != 12 || len(cfg.DNS.Listen) != 1 || cfg.DNS.Listen[0].Port() != 15555 {
		t.Fatalf("overrides: %+v %v", cfg.DNS, err)
	}
	text = strings.Replace(minimalDNS, "outbounds:", "capture: {mode: windivert, scope: global}\noutbounds:", 1)
	text = strings.Replace(text, "dns:\n", "dns:\n  hijack: true\n  listen: []\n", 1)
	cfg, _, err = loadText(t, text)
	if err != nil || len(cfg.DNS.Listen) != 0 {
		t.Fatalf("explicit empty listeners: %+v %v", cfg.DNS.Listen, err)
	}
	text = strings.Replace(minimalDNS, "    - outbound: direct", "    - geoip: CN\n      outbound: direct\n    - outbound: direct", 1)
	text = strings.Replace(text, "    - upstream: local", "    - geosite: cn\n      upstream: local\n    - upstream: local", 1)
	cfg, dir, err := loadText(t, text)
	if err != nil || cfg.Routing.GeoIPDB != filepath.Join(dir, "data", "geoip.dat") || cfg.DNS.GeoSiteFile != filepath.Join(dir, "data", "geosite.dat") {
		t.Fatalf("relative geo defaults: %+v %v", cfg, err)
	}
}

func TestDNSDomainRuleValidation(t *testing.T) {
	for _, rule := range []string{
		"domain: example.com", "domain_suffix: Example.COM.", "domain: xn--fsqu00a.xn--0zwm56d",
	} {
		text := strings.Replace(minimalDNS, "    - upstream: local", "    - "+rule+"\n      upstream: local\n    - upstream: local", 1)
		if _, _, err := loadText(t, text); err != nil {
			t.Fatalf("valid %s: %v", rule, err)
		}
	}
	for _, rule := range []string{
		"domain: '*.test'", "domain: example..com", "domain_suffix: .example.com", "domain: https://example.com", "domain: -bad.test", "domain: '.'", "domain: example.com\n      domain_suffix: example.com",
	} {
		text := strings.Replace(minimalDNS, "    - upstream: local", "    - "+rule+"\n      upstream: local\n    - upstream: local", 1)
		if _, _, err := loadText(t, text); err == nil {
			t.Fatalf("accepted invalid %s", rule)
		}
	}
	if _, _, err := loadText(t, strings.Replace(minimalDNS, "    - upstream: local", "    - domain: example.com\n      upstream: local", 1)); err == nil {
		t.Fatal("missing final default accepted")
	}
}

func TestDNSCacheConfig(t *testing.T) {
	cfg, _, err := loadText(t, minimalDNS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.Cache.Algorithm != "arc" || cfg.DNS.Cache.NegativeTTL != 60*time.Second || !cfg.DNS.Cache.Stale.IsEnabled() || cfg.DNS.Cache.Stale.StaleTTL != 24*time.Hour || cfg.DNS.Cache.Stale.ServeTTL != 5*time.Second || !cfg.DNS.Cache.Persist.IsEnabled() || cfg.DNS.Cache.Persist.SyncInterval != time.Hour {
		t.Fatalf("unexpected cache defaults: %+v", cfg.DNS.Cache)
	}

	valid := strings.Replace(minimalDNS, "dns:\n", "dns:\n  cache:\n    enabled: true\n    max_entries: 512\n    algorithm: lru\n    negative_ttl: 0s\n    stale:\n      enabled: false\n      stale_ttl: 15m\n      serve_ttl: 3s\n    persist:\n      enabled: false\n      file: custom/cache.bin\n      sync_interval: 5m\n", 1)
	cfg, _, err = loadText(t, valid)
	if err != nil {
		t.Fatalf("valid custom cache config failed: %v", err)
	}
	if cfg.DNS.Cache.Algorithm != "lru" || cfg.DNS.Cache.NegativeTTL != 0 || cfg.DNS.Cache.Stale.IsEnabled() || cfg.DNS.Cache.Stale.StaleTTL != 15*time.Minute || cfg.DNS.Cache.Stale.ServeTTL != 3*time.Second || cfg.DNS.Cache.Persist.IsEnabled() || cfg.DNS.Cache.Persist.SyncInterval != 5*time.Minute {
		t.Fatalf("unexpected custom cache: %+v", cfg.DNS.Cache)
	}

	for _, invalid := range []string{
		"algorithm: random",
		"negative_ttl: 2h",
		"stale:\n      stale_ttl: 48h",
		"stale:\n      serve_ttl: 2m",
		"persist:\n      sync_interval: 48h",
	} {
		bad := strings.Replace(minimalDNS, "dns:\n", "dns:\n  cache:\n    enabled: true\n    max_entries: 512\n    "+invalid+"\n", 1)
		if _, _, err := loadText(t, bad); err == nil {
			t.Fatalf("expected error for bad cache config %s", invalid)
		}
	}
}

func TestWebConfig(t *testing.T) {
	cfg, _, err := loadText(t, minimalDNS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Web.Enabled || cfg.Web.Listen != "" {
		t.Fatalf("expected web disabled by default: %+v", cfg.Web)
	}

	enabledText := minimalDNS + "\nweb:\n  enabled: true\n"
	cfg, _, err = loadText(t, enabledText)
	if err != nil {
		t.Fatalf("web enabled failed: %v", err)
	}
	if !cfg.Web.Enabled || cfg.Web.Listen != "127.0.0.1:9100" {
		t.Fatalf("expected web default listen 127.0.0.1:9100, got %+v", cfg.Web)
	}

	customText := minimalDNS + "\nweb:\n  listen: '127.0.0.1:8888'\n"
	cfg, _, err = loadText(t, customText)
	if err != nil {
		t.Fatalf("web custom listen failed: %v", err)
	}
	if !cfg.Web.Enabled || cfg.Web.Listen != "127.0.0.1:8888" {
		t.Fatalf("expected web enabled with custom listen, got %+v", cfg.Web)
	}

	emptyListenText := minimalDNS + "\nweb:\n  enabled: true\n  listen: ''\n"
	cfg, _, err = loadText(t, emptyListenText)
	if err != nil {
		t.Fatalf("web empty listen failed: %v", err)
	}
	if !cfg.Web.Enabled || cfg.Web.Listen != "127.0.0.1:9100" {
		t.Fatalf("expected web empty listen to default to 127.0.0.1:9100, got %+v", cfg.Web)
	}

	for _, invalid := range []string{
		"web:\n  listen: 'not-an-addr'\n",
		"web:\n  listen: '127.0.0.1:0'\n",
		"capture:\n  mode: windivert\n  port: 15080\nweb:\n  listen: '127.0.0.1:15080'\n",
	} {
		bad := minimalDNS + "\n" + invalid
		if _, _, err := loadText(t, bad); err == nil {
			t.Fatalf("expected error for invalid web config: %s", invalid)
		}
	}
}

func TestLogConfig(t *testing.T) {
	cfg, _, err := loadText(t, minimalDNS)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Log != "info" {
		t.Fatalf("expected default log level info, got %q", cfg.Log)
	}

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"log: debug\n", "debug"},
		{"log: DEBUG\n", "debug"},
		{"log: ' Warn '\n", "warn"},
		{"log: error\n", "error"},
		{"log: ''\n", "info"},
	} {
		cfg, _, err := loadText(t, tc.raw+minimalDNS)
		if err != nil {
			t.Fatalf("valid log config %q failed: %v", tc.raw, err)
		}
		if cfg.Log != tc.want {
			t.Fatalf("log config %q: got %q, want %q", tc.raw, cfg.Log, tc.want)
		}
	}

	for _, invalid := range []string{"log: trace\n", "log: fatal\n", "log: invalid\n"} {
		if _, _, err := loadText(t, invalid+minimalDNS); err == nil {
			t.Fatalf("expected error for invalid log config %q", invalid)
		}
	}
}

func TestIPv6FallbackConfig(t *testing.T) {
	cfg, _, err := loadText(t, minimalDNS)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Network.IsIPv6FallbackEnabled() || cfg.Network.IPv6FallbackDelay != DefaultIPv6FallbackDelay || cfg.Network.EffectiveIPv6FallbackDelay() != DefaultIPv6FallbackDelay {
		t.Fatalf("unexpected ipv6 fallback defaults: enabled=%v delay=%v", cfg.Network.IsIPv6FallbackEnabled(), cfg.Network.IPv6FallbackDelay)
	}

	custom := "network:\n  connect_timeout: 5s\n  ipv6_fallback: true\n  ipv6_fallback_delay: 250ms\n" + minimalDNS
	cfg, _, err = loadText(t, custom)
	if err != nil {
		t.Fatalf("valid ipv6 fallback config failed: %v", err)
	}
	if !cfg.Network.IsIPv6FallbackEnabled() || cfg.Network.IPv6FallbackDelay != 250*time.Millisecond {
		t.Fatalf("unexpected ipv6 fallback override: enabled=%v delay=%v", cfg.Network.IsIPv6FallbackEnabled(), cfg.Network.IPv6FallbackDelay)
	}

	disabled := "network:\n  connect_timeout: 200ms\n  ipv6_fallback: false\n  ipv6_fallback_delay: 300ms\n" + minimalDNS
	cfg, _, err = loadText(t, disabled)
	if err != nil {
		t.Fatalf("disabled ipv6 fallback should allow larger delay: %v", err)
	}
	if cfg.Network.IsIPv6FallbackEnabled() {
		t.Fatal("expected ipv6 fallback to be disabled")
	}

	for _, invalid := range []string{
		"network:\n  ipv6_fallback_delay: -10ms\n",
		"network:\n  ipv6_fallback: false\n  ipv6_fallback_delay: -1ms\n",
		"network:\n  ipv6_fallback_delay: 0s\n",
		"network:\n  connect_timeout: 5s\n  ipv6_fallback_delay: 5s\n",
		"network:\n  connect_timeout: 5s\n  ipv6_fallback_delay: 6s\n",
	} {
		if _, _, err := loadText(t, invalid+minimalDNS); err == nil {
			t.Fatalf("expected validation error for %q", invalid)
		}
	}
}

func TestNetworkDefaultsAndTCPKeepAliveConfig(t *testing.T) {
	cfg, _, err := loadText(t, minimalDNS)
	if err != nil {
		t.Fatal(err)
	}
	ka := cfg.Network.TCPKeepAlive
	if cfg.Network.IdleTimeout != time.Hour || cfg.Network.MaxConnections != 1024 || cfg.Network.MaxUDPSessions != 1024 {
		t.Fatalf("unexpected network defaults: %+v", cfg.Network)
	}
	if !ka.IsEnabled() || ka.Idle != 2*time.Hour || ka.Interval != 75*time.Second || ka.Count != 9 {
		t.Fatalf("unexpected tcp_keepalive defaults: %+v", ka)
	}

	var lc net.ListenConfig
	var d net.Dialer
	ka.ApplyToListenConfig(&lc)
	ka.ApplyToDialer(&d)
	if lc.KeepAlive != 0 || !lc.KeepAliveConfig.Enable || lc.KeepAliveConfig.Idle != 2*time.Hour || lc.KeepAliveConfig.Interval != 75*time.Second || lc.KeepAliveConfig.Count != 9 {
		t.Fatalf("unexpected ListenConfig keepalive: KeepAlive=%v Config=%+v", lc.KeepAlive, lc.KeepAliveConfig)
	}
	if d.KeepAlive != 0 || !d.KeepAliveConfig.Enable || d.KeepAliveConfig.Idle != 2*time.Hour || d.KeepAliveConfig.Interval != 75*time.Second || d.KeepAliveConfig.Count != 9 {
		t.Fatalf("unexpected Dialer keepalive: KeepAlive=%v Config=%+v", d.KeepAlive, d.KeepAliveConfig)
	}

	zeroIdleAndCustom := "network:\n  idle_timeout: 0s\n  max_udp_sessions: 4096\n  tcp_keepalive:\n    idle: 10m\n    interval: 30s\n    count: 5\n" + minimalDNS
	cfg, _, err = loadText(t, zeroIdleAndCustom)
	if err != nil {
		t.Fatalf("valid custom network config failed: %v", err)
	}
	if cfg.Network.IdleTimeout != 0 || cfg.Network.MaxUDPSessions != 4096 {
		t.Fatalf("unexpected overrides: %+v", cfg.Network)
	}
	ka = cfg.Network.TCPKeepAlive
	if !ka.IsEnabled() || ka.Idle != 10*time.Minute || ka.Interval != 30*time.Second || ka.Count != 5 {
		t.Fatalf("unexpected tcp_keepalive overrides: %+v", ka)
	}
	ka.ApplyToListenConfig(&lc)
	ka.ApplyToDialer(&d)
	if lc.KeepAliveConfig.Idle != 10*time.Minute || lc.KeepAliveConfig.Interval != 30*time.Second || lc.KeepAliveConfig.Count != 5 {
		t.Fatalf("unexpected custom ListenConfig keepalive: %+v", lc.KeepAliveConfig)
	}
	if d.KeepAliveConfig.Idle != 10*time.Minute || d.KeepAliveConfig.Interval != 30*time.Second || d.KeepAliveConfig.Count != 5 {
		t.Fatalf("unexpected custom Dialer keepalive: %+v", d.KeepAliveConfig)
	}

	for _, disabledYAML := range []string{
		"network:\n  tcp_keepalive:\n    enabled: false\n",
		"network:\n  tcp_keepalive:\n    enabled: false\n    idle: 0s\n    interval: 0s\n    count: 0\n",
	} {
		cfg, _, err = loadText(t, disabledYAML+minimalDNS)
		if err != nil {
			t.Fatalf("disabled tcp_keepalive failed (%q): %v", disabledYAML, err)
		}
		if cfg.Network.TCPKeepAlive.IsEnabled() {
			t.Fatalf("expected tcp_keepalive disabled for %q", disabledYAML)
		}
		cfg.Network.TCPKeepAlive.ApplyToListenConfig(&lc)
		cfg.Network.TCPKeepAlive.ApplyToDialer(&d)
		if lc.KeepAlive != -1 || lc.KeepAliveConfig.Enable {
			t.Fatalf("expected disabled ListenConfig keepalive, got KeepAlive=%v Config=%+v", lc.KeepAlive, lc.KeepAliveConfig)
		}
		if d.KeepAlive != -1 || d.KeepAliveConfig.Enable {
			t.Fatalf("expected disabled Dialer keepalive, got KeepAlive=%v Config=%+v", d.KeepAlive, d.KeepAliveConfig)
		}
	}

	if !(TCPKeepAlive{}).Equal(cfg.Network.TCPKeepAlive) == false {
		t.Fatal("default enabled and disabled TCPKeepAlive should not be equal")
	}
	if !(TCPKeepAlive{}).Equal(TCPKeepAlive{Idle: 2 * time.Hour, Interval: 75 * time.Second, Count: 9}) {
		t.Fatal("zero TCPKeepAlive should equal explicit Linux defaults")
	}

	for _, invalid := range []string{
		"network:\n  idle_timeout: -1s\n",
		"network:\n  max_udp_sessions: 16385\n",
		"network:\n  tcp_keepalive:\n    idle: 0s\n",
		"network:\n  tcp_keepalive:\n    idle: 500ms\n",
		"network:\n  tcp_keepalive:\n    idle: 48h\n",
		"network:\n  tcp_keepalive:\n    interval: 0s\n",
		"network:\n  tcp_keepalive:\n    count: 0\n",
		"network:\n  tcp_keepalive:\n    count: 101\n",
		"network:\n  tcp_keepalive:\n    enabled: false\n    idle: -1s\n",
	} {
		if _, _, err := loadText(t, invalid+minimalDNS); err == nil {
			t.Fatalf("expected validation error for %q", invalid)
		}
	}
}

func TestDuplicateConfigKeysRejected(t *testing.T) {
	for name, prefix := range map[string]string{
		"top-level": "version: 1\nversion: 1\n",
		"capture":   "capture: {mode: off, mode: off}\n",
		"nested":    "stats: {persist: {sync_interval: 0s, sync_interval: 1h}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := loadText(t, prefix+minimalDNS)
			if err == nil || !strings.Contains(err.Error(), "already defined") {
				t.Fatalf("expected duplicate key rejection, got %v", err)
			}
		})
	}
}
