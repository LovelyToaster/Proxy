package dnsengine

import (
	"math"
	"net/netip"
	"sync/atomic"
	"time"
)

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

// CachedEntries reads only the live cache size without sampling counters again.
func (e *Engine) CachedEntries() int {
	if e == nil {
		return 0
	}
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	return e.cache.size()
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

func (e *Engine) recordPutReject(reason putRejectReason) {
	switch reason {
	case rejectNoSOA:
		e.negativeNoSOA.Add(1)
	case rejectUncacheable:
		e.uncacheableResponses.Add(1)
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
