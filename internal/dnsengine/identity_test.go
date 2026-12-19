package dnsengine

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

func TestPreparedPolicyReuseAndInvalidation(t *testing.T) {
	makeConfig := func(addr string) config.DNS {
		return config.DNS{Enabled: true, Timeout: time.Second, Cache: config.DNSCache{Enabled: true, MaxEntries: 16},
			Upstreams: map[string]config.DNSUpstream{"up": {Type: "udp", Address: addr}},
			Rules:     []config.DNSRule{{Upstream: "up"}}}
	}
	const original = "127.0.0.1:15354"
	e, err := New(makeConfig(original), net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	originalID := e.cachePrefix
	q := new(dns.Msg).SetQuestion("identity.test.", dns.TypeA)
	k, _ := makeKey("up", q)
	e.cache.put(k, generationReply(q, 1), time.Now())
	for _, addr := range []string{original, "127.0.0.1:15355"} {
		cfg := makeConfig(addr)
		next, err := Prepare(cfg, net.Dialer{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		old := e.current()
		e.Replace(next)
		if e.current() == old {
			t.Fatal("generation not advanced")
		}
		if e.cachePrefix != policyPrefix(cfg, nil, "") {
			t.Fatal("wrong prefix", addr)
		}
		if addr == original && e.cachePrefix != originalID {
			t.Fatal("identity changed")
		}
		if addr != original && e.cache.size() != 0 {
			t.Fatal("old answers survived an upstream change")
		}
		if addr == original && e.cache.size() == 0 {
			t.Fatal("matching policy lost cached answer")
		}

	}
}

func TestPolicyChecksReferencedOutbound(t *testing.T) {
	makePolicy := func(password, geo string) *infrastructure {
		return &infrastructure{cfg: config.DNS{GeoSiteFile: geo, Upstreams: map[string]config.DNSUpstream{"up": {Type: "doh", Outbound: "proxy"}}},
			outbounds: map[string]config.Outbound{"proxy": {Type: "socks5", Address: "127.0.0.1:1080", Password: password}}}
	}
	base := makePolicy("first", "one.dat")
	other := makePolicy("first", "two.dat")
	other.outbounds["unused"] = config.Outbound{Type: "direct"}
	basePrefix, _ := base.cachePrefixes()
	otherPrefix, _ := other.cachePrefixes()
	if !samePolicyConfig(base, other) || basePrefix != otherPrefix {
		t.Fatal("unused outbound or GeoSite path affected identity")
	}
	changed := makePolicy("next", "one.dat")
	changedPrefix, _ := changed.cachePrefixes()
	if samePolicyConfig(base, changed) || basePrefix == changedPrefix {
		t.Fatal("missed outbound credential change")
	}
}
