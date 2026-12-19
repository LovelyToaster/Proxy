package dnsengine

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/encoding/protowire"
	"proxy.local/m0/internal/config"
)

func writeCacheGeoSite(t *testing.T, path string, names ...string) {
	t.Helper()
	addField := func(b []byte, number protowire.Number, data []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(b, number, protowire.BytesType), data)
	}
	category := addField(nil, 1, []byte("LOCAL"))
	for _, name := range names {
		domain := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 3)
		category = addField(category, 2, addField(domain, 2, []byte(name)))
	}
	if err := os.WriteFile(path, addField(nil, 1, category), 0600); err != nil {
		t.Fatal(err)
	}
}

func replaceCacheGeoSite(t *testing.T, e *Engine, cfg config.DNS, outbounds map[string]config.Outbound) {
	t.Helper()
	next, err := Prepare(cfg, net.Dialer{}, outbounds)
	if err != nil {
		t.Fatal(err)
	}
	e.Replace(next)
}

func TestGeoSiteCacheIdentity(t *testing.T) {
	for _, useGeoSite := range []bool{false, true} {
		t.Run(fmt.Sprintf("geosite=%t", useGeoSite), func(t *testing.T) {
			dir := t.TempDir()
			first, second := filepath.Join(dir, "one.dat"), filepath.Join(dir, "two.dat")
			writeCacheGeoSite(t, first, "move.test")
			writeCacheGeoSite(t, second, "move.test")
			file := filepath.Join(dir, "cache.dat")
			staleEnabled := false
			cfg := config.DNS{
				Enabled: true, Timeout: time.Second, GeoSiteFile: first,
				Upstreams: map[string]config.DNSUpstream{"default": {Type: "udp", Address: "127.0.0.1:5354"}},
				Rules:     []config.DNSRule{{Upstream: "default"}},
				Cache: config.DNSCache{Enabled: true, MaxEntries: 4096,
					Stale: config.DNSCacheStale{Enabled: &staleEnabled}, Persist: config.DNSCachePersist{File: file}},
			}
			if useGeoSite {
				cfg.Rules = append([]config.DNSRule{{GeoSite: "LOCAL", Upstream: "default"}}, cfg.Rules...)
			} else {
				writeCacheGeoSite(t, second, "other.test")
			}
			open := func() *Engine {
				t.Helper()
				e, err := New(cfg, net.Dialer{})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { e.Close() })
				return e
			}
			now := time.Now()
			legacy := policyPrefix(cfg, nil, "")
			legacyEntry := func(name string, stored time.Time) cacheSnapshot {
				q := new(dns.Msg).SetQuestion(name, dns.TypeA)
				key, _ := makeKey(legacy+"default", q)
				return cacheSnapshot{Key: key, Response: generationReply(q, 1), Stored: stored, TTL: 60}
			}
			if err := saveToFile(file, []cacheSnapshot{
				legacyEntry("legacy.test.", now), legacyEntry("expired.test.", now.Add(-time.Hour)),
			}); err != nil {
				t.Fatal(err)
			}
			e := open()
			wantLegacy := 1
			if useGeoSite {
				wantLegacy = 0
			}
			if got := e.Status().Cached; got != wantLegacy {
				t.Fatalf("legacy restore = %d, want %d", got, wantLegacy)
			}
			for i := range 4096 {
				q := new(dns.Msg).SetQuestion(fmt.Sprintf("host-%d.test.", i), dns.TypeA)
				key, _ := makeKey("default", q)
				e.cache.put(key, generationReply(q, 1), now)
			}
			prefix := e.cachePrefix
			cfg.GeoSiteFile = second
			replaceCacheGeoSite(t, e, cfg, nil)
			if e.cachePrefix != prefix || e.Status().Cached != 4096 {
				t.Fatal("compatible GeoSite update lost cache")
			}
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			e = open()
			if e.Status().Cached != 4096 {
				t.Fatal("compatible cache did not survive restart")
			}
			if err := e.Close(); err != nil {
				t.Fatal(err)
			}
			if useGeoSite {
				writeCacheGeoSite(t, second, "changed.test")
				e = open()
				if e.cachePrefix == prefix || e.Status().Cached != 0 {
					t.Fatal("restored disk cache under changed GeoSite content")
				}
			}
		})
	}
}

func TestGeoSiteCacheTransition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.dat")
	writeCacheGeoSite(t, path, "pinned.test")
	makeUpstream := func(last byte) string {
		return udpFixture(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			w.WriteMsg(generationReply(q, last))
		})).String()
	}
	cfg := config.DNS{
		Enabled: true, Timeout: time.Second, GeoSiteFile: path,
		Rules: []config.DNSRule{{Domain: "pinned.test", Upstream: "base"}, {GeoSite: "LOCAL", Upstream: "alternate"}, {Upstream: "base"}},
		Upstreams: map[string]config.DNSUpstream{
			"base": {Type: "udp", Address: makeUpstream(1)}, "alternate": {Type: "udp", Address: makeUpstream(2)},
		},
		Cache: config.DNSCache{Enabled: true, MaxEntries: 4096},
	}
	e, err := New(cfg, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	check := func(name string, last byte, want queryOutcome) {
		t.Helper()
		reply, outcome := e.answer(new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA))
		if outcome != want || len(reply.Answer) != 1 || !reply.Answer[0].(*dns.A).A.Equal(net.IPv4(192, 0, 2, last)) {
			t.Fatalf("%s: outcome = %v, want %v; answer = %v", name, outcome, want, reply.Answer)
		}
	}
	check("pinned.test", 1, outcomeUpstream)
	var moved []string
	for i := range 4095 {
		name := fmt.Sprintf("host-%d.test", i)
		check(name, 1, outcomeUpstream)
		if i < 8 {
			moved = append(moved, name)
		}
	}
	oldGeneration := e.current()
	writeCacheGeoSite(t, path, append(moved, "pinned.test")...)
	replaceCacheGeoSite(t, e, cfg, nil)
	if got := e.Status().Cached; got != 4088 {
		t.Fatalf("kept %d entries, want 4088", got)
	}
	for _, name := range moved {
		query := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
		key, _ := makeKey("base", query)
		e.putCurrent(oldGeneration, key, generationReply(query, 1))
		if _, state := e.cache.get(key, query, time.Now()); state != entryMiss {
			t.Fatal("old generation refilled an invalidated entry")
		}
		check(name, 2, outcomeUpstream)
	}
	check("host-99.test", 1, outcomeFresh)
	check("pinned.test", 1, outcomeFresh)
	writeCacheGeoSite(t, path, "pinned.test")
	replaceCacheGeoSite(t, e, cfg, nil)
	check(moved[0], 1, outcomeUpstream)
}

func TestGeoSiteCacheTransitionDependencies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.dat")
	writeCacheGeoSite(t, path)
	cfg := config.DNS{
		Enabled: true, Timeout: time.Second, GeoSiteFile: path,
		Rules: []config.DNSRule{
			{Domain: "via-doh.test", Upstream: "doh"}, {Domain: "via-proxy.test", Upstream: "proxy"},
			{Domain: "via-bootstrap.test", Upstream: "bootstrap"}, {Domain: "via-system.test", Upstream: "system"},
			{GeoSite: "LOCAL", Upstream: "alternate"}, {Upstream: "base"},
		},
		Upstreams: map[string]config.DNSUpstream{
			"base":      {Type: "udp", Address: "192.0.2.1:53"},
			"alternate": {Type: "udp", Address: "192.0.2.2:53"},
			"doh":       {Type: "doh", Address: "https://resolver.test/dns-query"},
			"proxy":     {Type: "doh", Address: "https://192.0.2.3/dns-query", Outbound: "proxy"},
			"bootstrap": {Type: "doh", Address: "https://resolver.test/dns-query", Bootstrap: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.4:53")}},
			"system":    {Type: "system"},
		},
		Cache: config.DNSCache{Enabled: true, MaxEntries: 16, NegativeTTL: time.Minute},
	}
	outbounds := map[string]config.Outbound{"proxy": {Type: "socks5", Address: "proxy.test:1080"}}
	e, err := New(cfg, net.Dialer{}, outbounds)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	now := time.Now()
	cases := []struct {
		name, policy string
		want         entryState
	}{
		{"via-doh.test.", "doh", entryMiss},
		{"via-proxy.test.", "proxy", entryMiss},
		{"via-bootstrap.test.", "bootstrap", entryFresh},
		{"via-system.test.", "system#0011223344556677", entryFresh},
	}
	for _, tc := range cases {
		query := new(dns.Msg).SetQuestion(tc.name, dns.TypeA)
		key, _ := makeKey(tc.policy, query)
		negative := new(dns.Msg).SetRcode(query, dns.RcodeNameError)
		if reason := e.cache.put(key, negative, now); reason != rejectNone {
			t.Fatalf("failed to insert negative answer: %v", reason)
		}
	}
	writeCacheGeoSite(t, path, "resolver.test", "proxy.test")
	replaceCacheGeoSite(t, e, cfg, outbounds)
	for _, tc := range cases {
		query := new(dns.Msg).SetQuestion(tc.name, dns.TypeA)
		key, _ := makeKey(tc.policy, query)
		reply, state := e.cache.get(key, query, now)
		if state != tc.want || state == entryFresh && reply.Rcode != dns.RcodeNameError {
			t.Fatalf("%s: state = %v, want %v; answer = %v", tc.name, state, tc.want, reply)
		}
	}
}

type pausedCacheKeys struct {
	dnsCache
	read, resume chan struct{}
}

func (c *pausedCacheKeys) keys() []cacheKey {
	keys := c.dnsCache.keys()
	close(c.read)
	<-c.resume
	return keys
}

func TestGeoSiteCacheTransitionConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "geo.dat")
	writeCacheGeoSite(t, path)
	cfg := config.DNS{
		Enabled: true, Timeout: time.Second, GeoSiteFile: path,
		Rules: []config.DNSRule{{GeoSite: "LOCAL", Upstream: "alternate"}, {Upstream: "base"}},
		Upstreams: map[string]config.DNSUpstream{
			"base": {Type: "udp", Address: "192.0.2.1:53"}, "alternate": {Type: "udp", Address: "192.0.2.2:53"},
		},
		Cache: config.DNSCache{Enabled: true, MaxEntries: 16,
			Stale: config.DNSCacheStale{StaleTTL: time.Hour}, Persist: config.DNSCachePersist{File: filepath.Join(t.TempDir(), "cache")}},
	}
	e, err := New(cfg, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	replies := make(chan struct{})
	defer func() {
		if replies != nil {
			close(replies)
		}
	}()
	release := replies
	started := make(chan struct{}, 2)
	e.upstreams["base"].Close()
	e.upstreams["base"] = &mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
		started <- struct{}{}
		<-release
		return generationReply(q, 1), nil
	}}
	keyFor := func(name string) (cacheKey, *dns.Msg) {
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("base", q)
		return key, q
	}
	stable, stableQuery := keyFor("stable.test.")
	e.cache.put(stable, generationReply(stableQuery, 1), time.Now())
	stale, staleQuery := keyFor("stale.test.")
	e.cache.put(stale, generationReply(staleQuery, 1), time.Now().Add(-2*time.Minute))
	moved, movedQuery := keyFor("moved.test.")
	cache := &pausedCacheKeys{dnsCache: e.cache, read: make(chan struct{}), resume: make(chan struct{})}
	e.cache = cache
	writeCacheGeoSite(t, path, "stale.test", "moved.test")
	next, err := Prepare(cfg, net.Dialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := e.current()
	queryDone := make(chan struct{})
	go func() {
		defer close(queryDone)
		e.answer(movedQuery)
	}()
	e.answer(staleQuery)
	await := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for GeoSite cache transition")
		}
	}
	await(started)
	await(started)
	published := make(chan struct{})
	resume := cache.resume
	defer func() {
		if resume != nil {
			close(resume)
		}
	}()
	go func() {
		defer close(published)
		e.Replace(next)
	}()
	await(cache.read)
	late, lateQuery := keyFor("late.test.")
	e.putCurrent(old, late, generationReply(lateQuery, 1))
	close(resume)
	resume = nil
	await(published)
	close(replies)
	replies = nil
	await(queryDone)
	old.live.Wait()
	for _, key := range []cacheKey{late, stale, moved} {
		q := new(dns.Msg).SetQuestion(key.question.Name, dns.TypeA)
		if _, state := e.cache.get(key, q, time.Now()); state != entryMiss {
			t.Fatalf("unverified key entered the new generation: %v", key)
		}
	}
	if got := e.Status().Cached; got != 1 {
		t.Fatalf("kept %d entries, want the stable entry only", got)
	}
	e.savePersist()
	restarted, err := New(cfg, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if got := restarted.Status().Cached; got != 1 {
		t.Fatalf("restarted with %d entries, want 1", got)
	}
}
