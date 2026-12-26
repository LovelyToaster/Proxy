package dnsengine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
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

type upstreamCounter struct {
	requests atomic.Uint64
	failures atomic.Uint64
	latency  latencyCounter
}

// LatencySnapshot holds raw count and nanosecond totals for lossless aggregation.
type LatencySnapshot struct {
	Count   uint64
	TotalNs uint64
}

// UpstreamMetrics holds raw monotonic counters for a single DNS upstream.
type UpstreamMetrics struct {
	Requests       uint64
	Failures       uint64
	LatencyCount   uint64
	LatencyTotalNs uint64
}

// DetailedStats exposes monotonic raw DNS counters for time-series aggregation.
type DetailedStats struct {
	Enabled              bool
	Queries              uint64
	CacheHits            uint64
	StaleHits            uint64
	UncacheableQueries   uint64
	UncacheableResponses uint64
	NegativeNoSOA        uint64
	SystemBypass         uint64
	Fallbacks            uint64
	Failures             uint64
	FreshLatency         LatencySnapshot
	StaleLatency         LatencySnapshot
	UpstreamLatency      LatencySnapshot
	FailureLatency       LatencySnapshot
	Upstreams            map[string]UpstreamMetrics
}

type queryOutcome uint8

const (
	outcomeUpstream queryOutcome = iota
	outcomeFresh
	outcomeStale
	outcomeFailure
)

type latencyCounter struct {
	count   atomic.Uint64
	totalNs atomic.Uint64
}

func (c *latencyCounter) record(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.count.Add(1)
	c.totalNs.Add(uint64(d))
}

func (c *latencyCounter) snapshot() (uint64, uint64) {
	return c.count.Load(), c.totalNs.Load()
}

func roundLatencyMs(totalNs, count uint64) float64 {
	if count == 0 {
		return 0
	}
	ms := float64(totalNs) / float64(count) / float64(time.Millisecond)
	return math.Round(ms*10000) / 10000
}

// LatencyStats holds cumulative average DNS query processing latency in milliseconds.
type LatencyStats struct {
	OverallMs  float64 `json:"overall_ms"`
	FreshMs    float64 `json:"fresh_ms"`
	StaleMs    float64 `json:"stale_ms"`
	UpstreamMs float64 `json:"upstream_ms"`
	FailureMs  float64 `json:"failure_ms"`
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

type Status struct {
	Enabled              bool              `json:"enabled"`
	Listen               []netip.AddrPort  `json:"listen,omitempty"`
	Queries              uint64            `json:"queries"`
	CacheHits            uint64            `json:"cache_hits"`
	StaleHits            uint64            `json:"stale_hits"`
	UncacheableQueries   uint64            `json:"uncacheable_queries"`
	UncacheableResponses uint64            `json:"uncacheable_responses"`
	NegativeNoSOA        uint64            `json:"negative_no_soa"`
	SystemBypass         uint64            `json:"system_bypass"`
	Cached               int               `json:"cached"`
	Fallbacks            uint64            `json:"fallbacks"`
	Failures             uint64            `json:"failures"`
	Latency              LatencyStats      `json:"latency"`
	UpstreamRequests     map[string]uint64 `json:"upstream_requests"`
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

func (e *Engine) Status() Status {
	if e == nil {
		return Status{}
	}
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	requests := make(map[string]uint64)
	e.upstreamRequests.Range(func(key, value any) bool { requests[key.(string)] = value.(*atomic.Uint64).Load(); return true })
	freshCnt, freshNs := e.latencyFresh.snapshot()
	staleCnt, staleNs := e.latencyStale.snapshot()
	upCnt, upNs := e.latencyUpstream.snapshot()
	failCnt, failNs := e.latencyFailure.snapshot()
	totalCnt := freshCnt + staleCnt + upCnt + failCnt
	totalNs := freshNs + staleNs + upNs + failNs
	return Status{
		Enabled: true, Listen: e.listen, Queries: e.queries.Load(), CacheHits: e.hits.Load(), StaleHits: e.staleHits.Load(),
		UncacheableQueries: e.uncacheableQueries.Load(), UncacheableResponses: e.uncacheableResponses.Load(),
		NegativeNoSOA: e.negativeNoSOA.Load(), SystemBypass: e.systemBypass.Load(),
		Cached: e.cache.size(), Fallbacks: e.fallbacks.Load(), Failures: e.failed.Load(),
		Latency: LatencyStats{
			OverallMs:  roundLatencyMs(totalNs, totalCnt),
			FreshMs:    roundLatencyMs(freshNs, freshCnt),
			StaleMs:    roundLatencyMs(staleNs, staleCnt),
			UpstreamMs: roundLatencyMs(upNs, upCnt),
			FailureMs:  roundLatencyMs(failNs, failCnt),
		},
		UpstreamRequests: requests,
	}
}

func (e *Engine) DetailedStats() DetailedStats {
	if e == nil {
		return DetailedStats{}
	}
	freshCnt, freshNs := e.latencyFresh.snapshot()
	staleCnt, staleNs := e.latencyStale.snapshot()
	upCnt, upNs := e.latencyUpstream.snapshot()
	failCnt, failNs := e.latencyFailure.snapshot()
	upstreams := make(map[string]UpstreamMetrics)
	e.upstreamStats.Range(func(key, value any) bool {
		c := value.(*upstreamCounter)
		cnt, ns := c.latency.snapshot()
		upstreams[key.(string)] = UpstreamMetrics{
			Requests:       c.requests.Load(),
			Failures:       c.failures.Load(),
			LatencyCount:   cnt,
			LatencyTotalNs: ns,
		}
		return true
	})
	return DetailedStats{
		Enabled:              true,
		Queries:              e.queries.Load(),
		CacheHits:            e.hits.Load(),
		StaleHits:            e.staleHits.Load(),
		UncacheableQueries:   e.uncacheableQueries.Load(),
		UncacheableResponses: e.uncacheableResponses.Load(),
		NegativeNoSOA:        e.negativeNoSOA.Load(),
		SystemBypass:         e.systemBypass.Load(),
		Fallbacks:            e.fallbacks.Load(),
		Failures:             e.failed.Load(),
		FreshLatency:         LatencySnapshot{Count: freshCnt, TotalNs: freshNs},
		StaleLatency:         LatencySnapshot{Count: staleCnt, TotalNs: staleNs},
		UpstreamLatency:      LatencySnapshot{Count: upCnt, TotalNs: upNs},
		FailureLatency:       LatencySnapshot{Count: failCnt, TotalNs: failNs},
		Upstreams:            upstreams,
	}
}

func (e *Engine) Flush() error {
	if e == nil {
		return errors.New("DNS is disabled")
	}
	e.persistMu.Lock()
	defer e.persistMu.Unlock()
	if e.closed {
		return errors.New("DNS is closed")
	}
	e.stopPersistLocked()
	defer e.startPersistLocked()
	e.policyMu.Lock()
	g := e.current()
	e.generation.Store(&queryGeneration{live: g.live})
	e.cache.clear()
	if e.fallbackMap != nil {
		e.fallbackMap.clear()
	}
	file := e.cachePersist.File
	e.policyMu.Unlock()
	if file != "" {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("DNS memory cache cleared, disk cache removal failed: %w", err)
		}
	}
	return nil
}

func (e *Engine) savePersist() {
	if e == nil {
		return
	}
	e.policyMu.RLock()
	persist := e.cachePersist
	prefix := e.cachePrefix
	c := e.cache
	e.policyMu.RUnlock()

	if !persist.IsEnabled() || persist.File == "" || c == nil || c.capacity() == 0 {
		return
	}
	snapshots := c.snapshot()
	for i := range snapshots {
		snapshots[i].Key.policy = prefix + snapshots[i].Key.policy
	}
	if err := saveToFile(persist.File, snapshots); err != nil {
		logging.Warnf("DNS cache persistence: save failed: %v", err)
	}
}

func (e *Engine) startPersistLocked() {
	if !e.cachePersist.IsEnabled() || e.cachePersist.File == "" || e.cachePersist.SyncInterval <= 0 || e.cache == nil || e.cache.capacity() == 0 {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	e.persistStop = stop
	e.persistDone = done
	go e.periodicSync(e.cachePersist.SyncInterval, stop, done)
}

func (e *Engine) stopPersist() {
	e.persistMu.Lock()
	defer e.persistMu.Unlock()
	e.stopPersistLocked()
}

func (e *Engine) stopPersistLocked() {
	if e.persistStop == nil {
		return
	}
	close(e.persistStop)
	<-e.persistDone
	e.persistStop = nil
	e.persistDone = nil
}

func (e *Engine) periodicSync(interval time.Duration, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			e.savePersist()
		}
	}
}

func (e *Engine) policy(name string) string {
	norm := geosite.Normalize(name)
	if len(e.compiled) > 0 {
		for _, c := range e.compiled {
			if c.rule.Default() || c.rule.MatchDomain(norm) || (c.matcher != nil && c.matcher.MatchNormalized(norm)) {
				return c.rule.Upstream
			}
		}
		return ""
	}
	for _, rule := range e.rules {
		if rule.Default() || rule.MatchDomain(norm) || (rule.GeoSite != "" && e.matchers[strings.ToUpper(rule.GeoSite)].MatchNormalized(norm)) {
			return rule.Upstream
		}
	}
	return ""
}

func (e *Engine) ServeDNS(w dns.ResponseWriter, query *dns.Msg) {
	response := e.handle(query)
	if w.LocalAddr().Network() == "udp" {
		truncate(query, response)
	}
	w.WriteMsg(response)
}

func (e *Engine) recordLatency(outcome queryOutcome, d time.Duration) {
	if e == nil {
		return
	}
	switch outcome {
	case outcomeFresh:
		e.latencyFresh.record(d)
	case outcomeStale:
		e.latencyStale.record(d)
	case outcomeFailure:
		e.latencyFailure.record(d)
	default:
		e.latencyUpstream.record(d)
	}
}

func (e *Engine) handle(query *dns.Msg) *dns.Msg {
	start := time.Now()
	e.queries.Add(1)
	select {
	case e.workers <- struct{}{}:
		defer func() { <-e.workers }()
	default:
		e.failed.Add(1)
		e.recordLatency(outcomeFailure, time.Since(start))
		return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
	}
	resp, outcome := e.answer(query)
	e.recordLatency(outcome, time.Since(start))
	return resp
}

func truncate(query, response *dns.Msg) {
	size := dns.MinMsgSize
	if opt := query.IsEdns0(); opt != nil {
		size = max(size, min(4096, int(opt.UDPSize())))
	}
	response.Truncate(size)
}

type missResult struct {
	response *dns.Msg
	err      error
}

func (e *Engine) recordPutReject(reason putRejectReason) {
	switch reason {
	case rejectNoSOA:
		e.negativeNoSOA.Add(1)
	case rejectUncacheable:
		e.uncacheableResponses.Add(1)
	}
}

func (e *Engine) exchangeWithFallback(policy string, up upstream.Upstream, fallbackName string, fallUp upstream.Upstream, query *dns.Msg) (*dns.Msg, bool, error) {
	start := time.Now()
	response, err := exchange(up, query)
	failed := err != nil || response.Rcode == dns.RcodeServerFailure
	e.recordUpstream(policy, time.Since(start), failed)
	fallback := fallbackName != "" && fallbackName != policy && fallUp != nil && failed
	if fallback {
		e.fallbacks.Add(1)
		fStart := time.Now()
		response, err = exchange(fallUp, query)
		fFailed := err != nil || response.Rcode == dns.RcodeServerFailure
		e.recordUpstream(fallbackName, time.Since(fStart), fFailed)
	}
	return response, fallback, err
}

func (e *Engine) answer(query *dns.Msg) (*dns.Msg, queryOutcome) {
	return e.answerFor(query, nil)
}

func (e *Engine) answerFor(query *dns.Msg, expected *queryGeneration) (*dns.Msg, queryOutcome) {
	g := expected
	if g == nil {
		g = e.current()
	}
	resp, outcome := e.answerCore(query, expected)
	if e.fallbackMap != nil && resp != nil && resp.Rcode == dns.RcodeSuccess && len(query.Question) == 1 {
		e.policyMu.RLock()
		if g == e.current() {
			e.fallbackMap.record(query.Question[0].Name, resp.Answer, time.Now())
		}
		e.policyMu.RUnlock()
	}
	return resp, outcome
}

func (e *Engine) answerCore(query *dns.Msg, expected *queryGeneration) (*dns.Msg, queryOutcome) {
	if query.Opcode != dns.OpcodeQuery {
		return new(dns.Msg).SetRcode(query, dns.RcodeNotImplemented), outcomeUpstream
	}
	if len(query.Question) != 1 {
		return new(dns.Msg).SetRcode(query, dns.RcodeFormatError), outcomeUpstream
	}
	question := query.Question[0]
	if question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR {
		return new(dns.Msg).SetRcode(query, dns.RcodeRefused), outcomeUpstream
	}
	e.policyMu.RLock()
	if e.closed {
		e.policyMu.RUnlock()
		return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure), outcomeFailure
	}
	g := e.current()
	if expected != nil && expected != g {
		e.policyMu.RUnlock()
		return nil, outcomeFailure
	}
	g.live.Add(1)
	defer g.live.Done()
	policy := e.policy(question.Name)
	up := e.upstreams[policy]
	fallbackName := e.fallback
	var fallUp upstream.Upstream
	if fallbackName != "" && fallbackName != policy {
		fallUp = e.upstreams[fallbackName]
	}
	cache := e.cache
	e.policyMu.RUnlock()

	cachePolicy := policy
	canReadCache, canRefresh := true, true
	if sysUp, dynamic := up.(*systemUpstream); dynamic {
		selected := sysUp.selectFor(context.Background(), question.Name)
		cachePolicy = selected.cacheKeyPolicy(policy)
		canReadCache = len(selected.targets) != 0
		canRefresh = selected.err == nil
		up = selected
	}
	key, cacheable := makeKey(cachePolicy, query)
	if !cacheable {
		e.uncacheableQueries.Add(1)
	}
	if cacheable && canReadCache && cache.capacity() > 0 {
		found, state := cache.get(key, query, time.Now())
		if state == entryFresh {
			e.hits.Add(1)
			if logging.Default.Enabled(context.Background(), slog.LevelDebug) {
				logging.Debugf("DNS cache hit %s type=%s policy=%s", question.Name, dns.TypeToString[question.Qtype], policy)
			}
			return found, outcomeFresh
		}
		if state == entryStale {
			e.hits.Add(1)
			e.staleHits.Add(1)
			if logging.Default.Enabled(context.Background(), slog.LevelDebug) {
				logging.Debugf("DNS stale hit %s type=%s policy=%s", question.Name, dns.TypeToString[question.Qtype], policy)
			}
			if canRefresh {
				e.refreshAsync(g, policy, key, up, fallbackName, fallUp)
			}
			return found, outcomeStale
		}
		fetch := func() missResult {
			response, fallback, err := e.exchangeWithFallback(policy, up, fallbackName, fallUp, query)
			if err == nil && response.Rcode != dns.RcodeServerFailure && !fallback {
				e.putCurrent(g, key, response)
			}
			if err == nil && logging.Default.Enabled(context.Background(), slog.LevelDebug) {
				logging.Debugf("DNS resolved %s type=%s policy=%s fallback=%v rcode=%s", question.Name, dns.TypeToString[question.Qtype], policy, fallback, dns.RcodeToString[response.Rcode])
			}
			return missResult{response: response, err: err}
		}
		var res missResult
		if !canRefresh || hasDNSCookie(query) {
			res = fetch()
		} else {
			v, _, shared := g.miss.Do(key.string(), func() (any, error) { return fetch(), nil })
			res = v.(missResult)
			if shared && logging.Default.Enabled(context.Background(), slog.LevelDebug) && e.missLog.Touch(monotime.Tick(time.Now()), time.Second) {
				logging.Debugf("DNS 并发未命中共用上游响应")
			}
		}
		if res.err != nil {
			e.failed.Add(1)
			logging.Warnf("DNS upstream %s: %v", policy, res.err)
			if staleMsg, state := cache.get(key, query, time.Now()); state == entryStale {
				e.staleHits.Add(1)
				return staleMsg, outcomeFailure
			}
			return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure), outcomeFailure
		}
		outcome := outcomeUpstream
		if res.response.Rcode == dns.RcodeServerFailure {
			e.failed.Add(1)
			outcome = outcomeFailure
			if staleMsg, state := cache.get(key, query, time.Now()); state == entryStale {
				e.staleHits.Add(1)
				return staleMsg, outcomeFailure
			}
		}
		out := res.response.Copy()
		out.Id = query.Id
		out.Question = append(out.Question[:0], query.Question...)
		return out, outcome
	}

	response, fallback, err := e.exchangeWithFallback(policy, up, fallbackName, fallUp, query)
	if err != nil {
		e.failed.Add(1)
		logging.Warnf("DNS upstream %s: %v", policy, err)
		return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure), outcomeFailure
	}
	if logging.Default.Enabled(context.Background(), slog.LevelDebug) {
		logging.Debugf("DNS resolved %s type=%s policy=%s fallback=%v rcode=%s", question.Name, dns.TypeToString[question.Qtype], policy, fallback, dns.RcodeToString[response.Rcode])
	}
	outcome := outcomeUpstream
	if response.Rcode == dns.RcodeServerFailure {
		e.failed.Add(1)
		outcome = outcomeFailure
	}
	response.Id = query.Id
	response.Question = append(response.Question[:0], query.Question...)
	return response, outcome
}

func (e *Engine) refreshAsync(g *queryGeneration, policy string, key cacheKey, up upstream.Upstream, fallbackName string, fallUp upstream.Upstream) {
	id := refreshKey{g, key}
	e.refreshMu.Lock()
	if _, busy := e.refreshing[id]; busy || len(e.refreshing) >= maxRefresh {
		e.refreshMu.Unlock()
		return
	}
	if e.refreshing == nil {
		e.refreshing = make(map[refreshKey]struct{})
	}
	e.refreshing[id] = struct{}{}
	e.refreshMu.Unlock()
	g.live.Go(func() {
		defer func() { e.refreshMu.Lock(); delete(e.refreshing, id); e.refreshMu.Unlock() }()
		req := new(dns.Msg)
		req.Id = dns.Id()
		req.SetQuestion(key.question.Name, key.question.Qtype)
		req.Question[0].Qclass = key.question.Qclass
		req.RecursionDesired = (key.flags & 1) != 0
		req.CheckingDisabled = (key.flags & 2) != 0
		req.AuthenticatedData = (key.flags & 4) != 0
		if (key.flags & 16) != 0 {
			opt := new(dns.OPT)
			opt.Hdr.Name = "."
			opt.Hdr.Rrtype = dns.TypeOPT
			opt.SetDo(true)
			req.Extra = []dns.RR{opt}
		}

		response, fallback, err := e.exchangeWithFallback(policy, up, fallbackName, fallUp, req)
		switch {
		case err != nil:
			e.logRefreshFailure("upstream_error")
		case response.Rcode == dns.RcodeServerFailure:
			e.logRefreshFailure("server_failure")
		case fallback:
			e.logRefreshFailure("fallback_answer")
		default:
			e.putCurrent(g, key, response)
		}
	})
}

func (e *Engine) logRefreshFailure(reason string) {
	if logging.Default.Enabled(context.Background(), slog.LevelDebug) && e.refreshLog.Touch(monotime.Tick(time.Now()), time.Second) {
		logging.Debugf("DNS 后台刷新未更新缓存 reason=%s", reason)
	}
}

func (e *Engine) recordUpstream(name string, d time.Duration, failed bool) {
	e.countUpstream(name)
	entry, ok := e.upstreamStats.Load(name)
	if !ok {
		entry, _ = e.upstreamStats.LoadOrStore(name, &upstreamCounter{})
	}
	c := entry.(*upstreamCounter)
	c.requests.Add(1)
	if failed {
		c.failures.Add(1)
	}
	c.latency.record(d)
}

func (e *Engine) countUpstream(name string) {
	counter, ok := e.upstreamRequests.Load(name)
	if !ok {
		counter, _ = e.upstreamRequests.LoadOrStore(name, new(atomic.Uint64))
	}
	counter.(*atomic.Uint64).Add(1)
}

// Replace takes ownership of the prepared policies while keeping listeners and counters.
func (e *Engine) Replace(next *Engine) {
	next.stopPersist()

	e.persistMu.Lock()
	if e.closed {
		e.persistMu.Unlock()
		next.prepared = true
		next.Close()
		return
	}
	// Compare immutable policies and cache keys outside the query write lock.
	sameConfig := samePolicyConfig(e.policySource, next.policySource)
	sameGeoSite := sameConfig && e.policySource.geoSiteID == next.policySource.geoSiteID
	if next.prepared && next.policySource != nil {
		if sameGeoSite {
			next.cachePrefix = e.cachePrefix
		} else {
			next.cachePrefix, _ = next.policySource.cachePrefixes()
		}
	}
	var keep map[cacheKey]struct{}
	if sameConfig && !sameGeoSite && e.cache.capacity() > 0 {
		keep = compatibleCacheKeys(e.cache.keys(), e.policySource, next.policySource)
	}
	e.stopPersistLocked()
	e.policyMu.Lock()
	oldGen := e.generation.Swap(nil)
	oldServers, oldBootstrap := e.upstreams, e.bootstrap
	var kept, removed int
	switch {
	case keep != nil:
		kept, removed = e.cache.retain(keep)
		next.cache = e.cache
	case next.cachePrefix != "" && next.cachePrefix == e.cachePrefix:
		next.cache = e.cache
	}
	e.cachePrefix = next.cachePrefix
	e.policySource = next.policySource
	e.resolver = next.resolver
	e.upstreams, e.bootstrap, e.rules, e.compiled, e.matchers, e.fallback, e.cache = next.upstreams, next.bootstrap, next.rules, next.compiled, next.matchers, next.fallback, next.cache
	e.cachePersist = next.cachePersist
	if e.fallbackMap != nil {
		e.fallbackMap.clear()
	}
	e.startPersistLocked()
	e.policyMu.Unlock()
	if keep != nil {
		logging.Infof("DNS cache after GeoSite update: kept=%d removed=%d", kept, removed)
	}
	// Only engines that served queries can still have callers using the old upstreams.
	if oldGen == nil {
		_ = closeUpstreams(oldServers, oldBootstrap)
	} else {
		e.retired.Go(func() { oldGen.live.Wait(); _ = closeUpstreams(oldServers, oldBootstrap) })
	}
	e.persistMu.Unlock()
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

func exchange(up upstream.Upstream, query *dns.Msg) (*dns.Msg, error) {
	if up == nil {
		return nil, errors.New("no DNS upstream selected")
	}
	response, err := up.Exchange(query)
	return checkedResponse(query, response, err)
}

func checkedResponse(query, response *dns.Msg, err error) (*dns.Msg, error) {
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Response || response.Opcode != query.Opcode || len(response.Question) != 1 {
		return nil, errors.New("invalid DNS upstream response")
	}
	actual, expected := response.Question[0], query.Question[0]
	if actual.Qclass != expected.Qclass || actual.Qtype != expected.Qtype || !strings.EqualFold(actual.Name, expected.Name) {
		return nil, errors.New("DNS upstream question mismatch")
	}
	return response, nil
}

type Servers struct {
	items   []*dns.Server
	failure chan error
	workers sync.WaitGroup
	closing atomic.Bool
}

func (e *Engine) Start() (*Servers, error) {
	group := &Servers{failure: make(chan error, 1)}
	if e == nil {
		return group, nil
	}
	for _, address := range e.listen {
		tcp, err := net.Listen("tcp", address.String())
		if err != nil {
			group.closeBound()
			return nil, err
		}
		udp, err := net.ListenPacket("udp", address.String())
		if err != nil {
			tcp.Close()
			group.closeBound()
			return nil, err
		}
		group.items = append(group.items,
			&dns.Server{Listener: tcp, Handler: e, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxTCPQueries: 32},
			&dns.Server{PacketConn: udp, Handler: e, UDPSize: 4096, WriteTimeout: 3 * time.Second})
	}
	for _, server := range group.items {
		ready := make(chan struct{})
		done := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		group.workers.Go(func() {
			defer close(done)
			if err := server.ActivateAndServe(); err != nil && !group.closing.Load() {
				select {
				case group.failure <- err:
				default:
				}
			}
		})
		select {
		case <-ready:
		case <-done:
			group.closeBound()
			group.workers.Wait()
			return nil, fmt.Errorf("start DNS listener: %w", <-group.failure)
		}
	}
	return group, nil
}

func (s *Servers) closeBound() {
	for _, server := range s.items {
		if server.Listener != nil {
			server.Listener.Close()
		}
		if server.PacketConn != nil {
			server.PacketConn.Close()
		}
	}
}

func (s *Servers) Failure() <-chan error { return s.failure }

func (s *Servers) Close() {
	s.closing.Store(true)
	var workers sync.WaitGroup
	for _, server := range s.items {
		workers.Go(func() { server.Shutdown() })
	}
	workers.Wait()
	s.workers.Wait()
}

func Probe(ctx context.Context, address netip.AddrPort, network, name string, qtype uint16) (*dns.Msg, error) {
	name = dns.Fqdn(name)
	if _, ok := dns.IsDomainName(name); !ok {
		return nil, errors.New("invalid DNS name")
	}
	query := new(dns.Msg)
	query.SetQuestion(name, qtype)
	if network == "udp" {
		query.SetEdns0(1232, false)
	}
	client := &dns.Client{Net: network}
	if deadline, ok := ctx.Deadline(); ok {
		client.Timeout = time.Until(deadline)
	}
	response, _, err := client.ExchangeContext(ctx, query, address.String())
	return response, err
}
