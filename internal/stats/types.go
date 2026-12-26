package stats

import (
	"fmt"
	"math"
	"time"
)

const (
	BucketDuration = 5 * time.Minute
	BucketSeconds  = int64(BucketDuration / time.Second)

	Range1H      = "1h"
	Range24H     = "24h"
	Range7D      = "7d"
	RangeSession = "session"
)

// ParseRange validates and normalizes a stats range query parameter.
func ParseRange(raw string) (string, error) {
	switch raw {
	case "", Range24H:
		return Range24H, nil
	case Range1H, Range7D, RangeSession:
		return raw, nil
	default:
		return "", fmt.Errorf("invalid stats range %q: expected 1h, 24h, 7d, or session", raw)
	}
}

type TCPErrors struct {
	LimitRejected uint64 `json:"limit_rejected"`
	RoutingFailed uint64 `json:"routing_failed"`
	PrepareFailed uint64 `json:"prepare_failed"`
	DialFailed    uint64 `json:"dial_failed"`
	RelayFailed   uint64 `json:"relay_failed"`
}

func (e TCPErrors) Total() uint64 {
	return e.LimitRejected + e.RoutingFailed + e.PrepareFailed + e.DialFailed + e.RelayFailed
}

type UDPDrops struct {
	InvalidInput uint64 `json:"invalid_input"`
	NoRoute      uint64 `json:"no_route"`
	SessionLimit uint64 `json:"session_limit"`
	QueueFull    uint64 `json:"queue_full"`
	Budget       uint64 `json:"budget"`
	SessionExit  uint64 `json:"session_exit"`
}

func (d UDPDrops) Total() uint64 {
	return d.InvalidInput + d.NoRoute + d.SessionLimit + d.QueueFull + d.Budget + d.SessionExit
}

type UDPFailures struct {
	Open       uint64 `json:"open"`
	ReplySetup uint64 `json:"reply_setup"`
	Send       uint64 `json:"send"`
	Receive    uint64 `json:"receive"`
	ReplyWrite uint64 `json:"reply_write"`
}

func (f UDPFailures) Total() uint64 {
	return f.Open + f.ReplySetup + f.Send + f.Receive + f.ReplyWrite
}

type OutboundCounters struct {
	TCP          uint64 `json:"tcp"`
	UDP          uint64 `json:"udp"`
	Failures     uint64 `json:"failures"`
	PostFailures uint64 `json:"post_failures,omitempty"`
}

type LatencyCounter struct {
	Count   uint64 `json:"count"`
	TotalNs uint64 `json:"total_ns"`
}

type DNSUpstreamCounters struct {
	Requests       uint64 `json:"requests"`
	Failures       uint64 `json:"failures"`
	LatencyCount   uint64 `json:"latency_count"`
	LatencyTotalNs uint64 `json:"latency_total_ns"`
}

type DNSCounters struct {
	Queries              uint64                         `json:"queries"`
	CacheHits            uint64                         `json:"cache_hits"`
	StaleHits            uint64                         `json:"stale_hits"`
	UncacheableQueries   uint64                         `json:"uncacheable_queries"`
	UncacheableResponses uint64                         `json:"uncacheable_responses"`
	NegativeNoSOA        uint64                         `json:"negative_no_soa"`
	SystemBypass         uint64                         `json:"system_bypass"`
	Fallbacks            uint64                         `json:"fallbacks"`
	Failures             uint64                         `json:"failures"`
	FreshLatency         LatencyCounter                 `json:"fresh_latency"`
	StaleLatency         LatencyCounter                 `json:"stale_latency"`
	UpstreamLatency      LatencyCounter                 `json:"upstream_latency"`
	FailureLatency       LatencyCounter                 `json:"failure_latency"`
	Upstreams            map[string]DNSUpstreamCounters `json:"upstreams,omitempty"`
}

// Snapshot holds monotonic process-lifetime counter values for delta ingestion.
type Snapshot struct {
	TCPConnected           map[string]uint64
	TCPOutboundFailed      map[string]uint64
	TCPOutboundRelayFailed map[string]uint64
	TCPIPv4                uint64
	TCPIPv6                uint64
	IPv6Attempts           uint64
	IPv6Fallbacks          uint64
	TCPErrors              TCPErrors

	UDPOpened                map[string]uint64
	UDPOutboundFailed        map[string]uint64
	UDPOutboundSessionFailed map[string]uint64
	UDPIPv4                  uint64
	UDPIPv6                  uint64
	UDPDrops                 UDPDrops
	UDPFailures              UDPFailures
	KernelDropped            *uint64
	CaptureDropped           *uint64

	DNSEnabled bool
	DNS        DNSCounters
}

// LiveContext holds current non-cumulative runtime metadata for query rendering.
type LiveContext struct {
	MaxTCP           int
	MaxUDP           int
	PendingBytes     int64
	PendingLimit     int64
	OutboundTypes    map[string]string
	DNSUpstreamTypes map[string]string
}

// Slot represents a single 5-minute UTC-aligned statistics aggregation slot.
type Slot struct {
	StartUnix         int64                       `json:"start_unix"`
	TCP               uint64                      `json:"tcp,omitempty"`
	UDP               uint64                      `json:"udp,omitempty"`
	TCPPeak           int                         `json:"tcp_peak,omitempty"`
	UDPPeak           int                         `json:"udp_peak,omitempty"`
	IPv4              uint64                      `json:"ipv4,omitempty"`
	IPv6              uint64                      `json:"ipv6,omitempty"`
	IPv6Attempts      uint64                      `json:"ipv6_attempts,omitempty"`
	IPv6Fallbacks     uint64                      `json:"ipv6_fallbacks,omitempty"`
	TCPErrors         TCPErrors                   `json:"tcp_errors,omitempty"`
	UDPDrops          UDPDrops                    `json:"udp_drops,omitempty"`
	UDPFailures       UDPFailures                 `json:"udp_failures,omitempty"`
	KernelDropped     uint64                      `json:"kernel_dropped,omitempty"`
	HasKernelDropped  bool                        `json:"has_kernel_dropped,omitempty"`
	CaptureDropped    uint64                      `json:"capture_dropped,omitempty"`
	HasCaptureDropped bool                        `json:"has_capture_dropped,omitempty"`
	Outbounds         map[string]OutboundCounters `json:"outbounds,omitempty"`
	DNS               DNSCounters                 `json:"dns,omitempty"`
}

type DNSLatency struct {
	OverallMs  float64 `json:"overall_ms"`
	FreshMs    float64 `json:"fresh_ms"`
	StaleMs    float64 `json:"stale_ms"`
	UpstreamMs float64 `json:"upstream_ms"`
	FailureMs  float64 `json:"failure_ms"`
}

type DNSUpstreamSummary struct {
	Name       string  `json:"name"`
	Type       string  `json:"type,omitempty"`
	Requests   uint64  `json:"requests"`
	Failures   uint64  `json:"failures"`
	AvgLatency float64 `json:"avg_latency_ms"`
}

type OutboundSummary struct {
	Name        string  `json:"name"`
	Type        string  `json:"type,omitempty"`
	TCP         uint64  `json:"tcp"`
	UDP         uint64  `json:"udp"`
	Failures    uint64  `json:"failures"`
	SuccessRate float64 `json:"success_rate"`
}

type TCPSummary struct {
	Connections    uint64    `json:"connections"`
	PeakActive     int       `json:"peak_active"`
	MaxConnections int       `json:"max_connections"`
	ErrorsTotal    uint64    `json:"errors_total"`
	Errors         TCPErrors `json:"errors"`
}

type UDPSummary struct {
	Sessions       uint64      `json:"sessions"`
	PeakActive     int         `json:"peak_active"`
	MaxSessions    int         `json:"max_sessions"`
	Dropped        uint64      `json:"dropped"`
	Drops          UDPDrops    `json:"drops"`
	FailuresTotal  uint64      `json:"failures_total"`
	Failures       UDPFailures `json:"failures"`
	PendingBytes   int64       `json:"pending_bytes"`
	PendingLimit   int64       `json:"pending_limit"`
	KernelDropped  *uint64     `json:"kernel_dropped"`
	CaptureDropped *uint64     `json:"capture_dropped"`
}

type DNSSummary struct {
	Enabled              bool                 `json:"enabled"`
	Queries              uint64               `json:"queries"`
	CacheHits            uint64               `json:"cache_hits"`
	FreshHits            uint64               `json:"fresh_hits"`
	StaleHits            uint64               `json:"stale_hits"`
	UpstreamQueries      uint64               `json:"upstream_queries"`
	Failures             uint64               `json:"failures"`
	Fallbacks            uint64               `json:"fallbacks"`
	HitRate              float64              `json:"hit_rate"`
	UncacheableQueries   uint64               `json:"uncacheable_queries"`
	UncacheableResponses uint64               `json:"uncacheable_responses"`
	NegativeNoSOA        uint64               `json:"negative_no_soa"`
	SystemBypass         uint64               `json:"system_bypass"`
	Latency              DNSLatency           `json:"latency"`
	Upstreams            []DNSUpstreamSummary `json:"upstreams"`
}

type Summary struct {
	TCP           TCPSummary        `json:"tcp"`
	UDP           UDPSummary        `json:"udp"`
	DNS           DNSSummary        `json:"dns"`
	IPv4          uint64            `json:"ipv4"`
	IPv6          uint64            `json:"ipv6"`
	IPv6Attempts  uint64            `json:"ipv6_attempts"`
	IPv6Fallbacks uint64            `json:"ipv6_fallbacks"`
	Outbounds     []OutboundSummary `json:"outbounds"`
}

type Point struct {
	Timestamp            time.Time `json:"timestamp"`
	TCP                  uint64    `json:"tcp"`
	UDP                  uint64    `json:"udp"`
	TCPPeak              int       `json:"tcp_peak"`
	UDPPeak              int       `json:"udp_peak"`
	DNSQueries           uint64    `json:"dns_queries"`
	DNSHitRate           float64   `json:"dns_hit_rate"`
	DNSLatencyOverallMs  float64   `json:"dns_latency_overall_ms"`
	DNSLatencyUpstreamMs float64   `json:"dns_latency_upstream_ms"`
	DNSLatencyFreshMs    float64   `json:"dns_latency_fresh_ms"`
	TCPErrors            uint64    `json:"tcp_errors"`
	UDPDropped           uint64    `json:"udp_dropped"`
	UDPFailures          uint64    `json:"udp_failures"`
	DNSFailures          uint64    `json:"dns_failures"`
}

type Report struct {
	Range          string     `json:"range"`
	StepSeconds    int        `json:"step_seconds"`
	StartedAt      time.Time  `json:"started_at"`
	SampledAt      time.Time  `json:"sampled_at"`
	LastSavedAt    *time.Time `json:"last_saved_at"`
	RetentionDays  int        `json:"retention_days"`
	PersistEnabled bool       `json:"persist_enabled"`
	TrendCapped    bool       `json:"trend_capped"`
	Summary        Summary    `json:"summary"`
	Points         []Point    `json:"points"`
}

func roundMs(totalNs, count uint64) float64 {
	if count == 0 {
		return 0
	}
	ms := float64(totalNs) / float64(count) / float64(time.Millisecond)
	return math.Round(ms*10000) / 10000
}

func roundPercent(num, den uint64) float64 {
	if den == 0 {
		return 0
	}
	pct := float64(num) * 100.0 / float64(den)
	return math.Round(pct*100) / 100
}
