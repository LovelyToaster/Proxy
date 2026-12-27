package dnsengine

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/geosite"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/monotime"
	"proxy.local/m0/internal/systemdns"
)

type Engine struct {
	policyMu             sync.RWMutex
	listen               []netip.AddrPort
	upstreams            map[string]upstream.Upstream
	bootstrap            []io.Closer
	rules                []config.DNSRule
	compiled             []compiledRule
	matchers             map[string]*geosite.Matcher
	fallback             string
	cache                dnsCache
	cachePersist         config.DNSCachePersist
	persistMu            sync.Mutex
	persistStop          chan struct{}
	persistDone          chan struct{}
	generation           atomic.Pointer[queryGeneration]
	refreshMu            sync.Mutex
	refreshing           map[refreshKey]struct{}
	retired              sync.WaitGroup
	closed               bool
	prepared             bool
	cachePrefix          string
	policySource         *infrastructure
	resolver             *net.Resolver
	fallbackMap          *fallbackRegistry
	workers              chan struct{}
	queries              atomic.Uint64
	hits                 atomic.Uint64
	staleHits            atomic.Uint64
	uncacheableQueries   atomic.Uint64
	uncacheableResponses atomic.Uint64
	negativeNoSOA        atomic.Uint64
	systemBypass         atomic.Uint64
	fallbacks            atomic.Uint64
	failed               atomic.Uint64
	latencyFresh         latencyCounter
	latencyStale         latencyCounter
	latencyUpstream      latencyCounter
	latencyFailure       latencyCounter
	packets              sync.WaitGroup
	upstreamRequests     sync.Map
	upstreamStats        sync.Map
	missLog              monotime.Activity
	refreshLog           monotime.Activity
}

type compiledRule struct {
	rule    config.DNSRule
	matcher *geosite.Matcher
}

func compileRules(rules []config.DNSRule, matchers map[string]*geosite.Matcher) []compiledRule {
	out := make([]compiledRule, len(rules))
	for i, r := range rules {
		var m *geosite.Matcher
		if r.GeoSite != "" {
			m = matchers[strings.ToUpper(r.GeoSite)]
		}
		out[i] = compiledRule{rule: r, matcher: m}
	}
	return out
}

func New(cfg config.DNS, dialer net.Dialer, outboundSets ...map[string]config.Outbound) (*Engine, error) {
	return buildEngine(false, cfg, dialer, outboundSets...)
}

// Prepare validates a candidate without owning the active cache file or timer.
func Prepare(cfg config.DNS, dialer net.Dialer, outbounds map[string]config.Outbound) (*Engine, error) {
	return buildEngine(true, cfg, dialer, outbounds)
}

func buildEngine(prepared bool, cfg config.DNS, dialer net.Dialer, outboundSets ...map[string]config.Outbound) (*Engine, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	var categories []string
	for _, rule := range cfg.Rules {
		if rule.GeoSite != "" {
			categories = append(categories, rule.GeoSite)
		}
	}
	matchers, geoSiteID, err := geosite.Load(cfg.GeoSiteFile, categories)
	if err != nil {
		return nil, err
	}
	entries := 0
	if cfg.Cache.Enabled {
		entries = cfg.Cache.MaxEntries
	}
	cacheOpts := cacheOptions{
		algorithm:   cfg.Cache.Algorithm,
		maxEntries:  entries,
		negativeTTL: uint32(cfg.Cache.NegativeTTL.Seconds()),
		stale: staleOptions{
			enabled:  cfg.Cache.Enabled && cfg.Cache.Stale.IsEnabled(),
			staleTTL: cfg.Cache.Stale.StaleTTL,
			serveTTL: uint32(cfg.Cache.Stale.ServeTTL.Seconds()),
		},
	}
	cacheInstance := newCacheWithOptions(cacheOpts)
	root := &infrastructure{cfg: cfg, matchers: matchers, geoSiteID: geoSiteID, dialer: dialer}
	if len(outboundSets) > 0 {
		root.outbounds = outboundSets[0]
	}
	// A prepared engine does not load from disk. Resolve its cache identity
	// against the active snapshot only when it is actually published.
	var prefix, legacyPrefix string
	if !prepared {
		prefix, legacyPrefix = root.cachePrefixes()
	}
	if !prepared && cfg.Cache.Enabled && cfg.Cache.Persist.IsEnabled() && cfg.Cache.Persist.File != "" && entries > 0 {
		if loaded, err := loadFromFile(cfg.Cache.Persist.File, time.Now(), cacheOpts.stale); err == nil && len(loaded) > 0 {
			cacheInstance.restore(compatibleEntries(loaded, prefix, legacyPrefix), time.Now())
		} else if err != nil && !os.IsNotExist(err) {
			logging.Warnf("DNS cache persistence: load failed: %v", err)
		}
	}
	e := &Engine{
		listen: cfg.Listen, upstreams: make(map[string]upstream.Upstream), rules: cfg.Rules,
		compiled: compileRules(cfg.Rules, matchers),
		matchers: matchers, fallback: cfg.Fallback, cache: cacheInstance, fallbackMap: newFallbackRegistry(fallbackMapCapacity), workers: make(chan struct{}, 128),
		cachePersist: cfg.Cache.Persist, prepared: true, cachePrefix: prefix,
	}
	e.policySource = root
	e.resolver = root.netResolver()
	for name := range cfg.Upstreams {
		if err := root.checkUpstream(name); err != nil {
			return nil, err
		}
	}
	for name, item := range cfg.Upstreams {
		path, _ := root.child(name)
		dialer := dialer
		dialer.Resolver = path.netResolver()
		if item.Outbound != "" {
			if item.Type != "doh" || len(outboundSets) == 0 {
				e.Close()
				return nil, fmt.Errorf("dns.upstreams.%s: outbound requires doh and an outbound map", name)
			}
			proxy, ok := outboundSets[0][item.Outbound]
			if !ok {
				e.Close()
				return nil, fmt.Errorf("dns.upstreams.%s: unknown outbound", name)
			}
			resolver, err := newProxiedDoH(item, cfg.Listen, cfg.Timeout, dialer, proxy, nil)
			if err != nil {
				e.Close()
				return nil, fmt.Errorf("dns.upstreams.%s: %w", name, err)
			}
			e.upstreams[name] = resolver
			continue
		}
		if item.Type == "system" {
			e.upstreams[name] = &systemUpstream{listen: cfg.Listen, timeout: cfg.Timeout, dialer: dialer, discover: systemdns.Discover}
			continue
		}
		var bootstrap upstream.Resolver = path
		resolver, closers, err := buildUpstream(item, cfg.Listen, cfg.Timeout, nil, bootstrap)
		if err != nil {
			e.Close()
			return nil, fmt.Errorf("dns.upstreams.%s: %w", name, err)
		}
		e.bootstrap = append(e.bootstrap, closers...)
		e.upstreams[name] = resolver
	}
	e.prepared = prepared
	if !prepared {
		e.startPersistLocked()
	}
	return e, nil
}

func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.persistMu.Lock()
	defer e.persistMu.Unlock()
	e.stopPersistLocked()
	e.packets.Wait()
	e.policyMu.Lock()
	e.closed = true
	g := e.current()
	e.policyMu.Unlock()
	g.live.Wait()
	e.retired.Wait()
	if !e.prepared {
		e.savePersist()
	}
	return closeUpstreams(e.upstreams, e.bootstrap)
}

func closeUpstreams(servers map[string]upstream.Upstream, bootstrap []io.Closer) error {
	var err error
	for _, u := range servers {
		err = errors.Join(err, u.Close())
	}
	return errors.Join(err, closeAll(bootstrap))
}

// Dialer binds internal hostname lookups to an immutable DNS policy snapshot.
func (e *Engine) Dialer(d net.Dialer) net.Dialer {
	if e == nil {
		return d
	}
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	d.Resolver = e.resolver
	return d
}
