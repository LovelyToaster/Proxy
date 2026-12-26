package stats

import (
	"testing"
	"time"
)

func uint64Ptr(v uint64) *uint64 { return &v }

func TestStoreCollectAndQueryRanges(t *testing.T) {
	base := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	store := NewStore(Options{
		StartedAt:      base,
		RetentionDays:  7,
		PersistEnabled: true,
	})

	store.ObserveTCPActive(12)
	store.ObserveUDPActive(5)
	snap1 := Snapshot{
		TCPConnected:      map[string]uint64{"direct": 10, "proxy": 4},
		TCPOutboundFailed: map[string]uint64{"proxy": 1},
		TCPIPv4:           10,
		TCPIPv6:           4,
		IPv6Attempts:      4,
		IPv6Fallbacks:     1,
		TCPErrors:         TCPErrors{DialFailed: 1, LimitRejected: 2},
		UDPOpened:         map[string]uint64{"direct": 3},
		UDPIPv4:           2,
		UDPIPv6:           1,
		UDPDrops:          UDPDrops{Budget: 4, QueueFull: 1},
		UDPFailures:       UDPFailures{Send: 1},
		CaptureDropped:    uint64Ptr(2),
		DNSEnabled:        true,
		DNS: DNSCounters{
			Queries:              20,
			CacheHits:            15,
			StaleHits:            2,
			UncacheableQueries:   1,
			UncacheableResponses: 2,
			NegativeNoSOA:        1,
			SystemBypass:         1,
			Fallbacks:            1,
			Failures:             1,
			FreshLatency:         LatencyCounter{Count: 13, TotalNs: 13 * uint64(200*time.Microsecond)},
			StaleLatency:         LatencyCounter{Count: 2, TotalNs: 2 * uint64(300*time.Microsecond)},
			UpstreamLatency:      LatencyCounter{Count: 4, TotalNs: 4 * uint64(30*time.Millisecond)},
			FailureLatency:       LatencyCounter{Count: 1, TotalNs: uint64(100 * time.Millisecond)},
			Upstreams: map[string]DNSUpstreamCounters{
				"mainland": {Requests: 3, Failures: 0, LatencyCount: 3, LatencyTotalNs: 3 * uint64(10*time.Millisecond)},
				"remote":   {Requests: 2, Failures: 1, LatencyCount: 2, LatencyTotalNs: 2 * uint64(60*time.Millisecond)},
			},
		},
	}
	store.Collect(base.Add(2*time.Minute), snap1)

	// Next 5-minute slot with additional deltas and higher concurrency peak.
	store.ObserveTCPActive(25)
	store.ObserveUDPActive(9)
	snap2 := cloneSnapshot(snap1)
	snap2.TCPConnected["direct"] = 16
	snap2.TCPIPv4 = 15
	snap2.TCPIPv6 = 5
	snap2.TCPErrors.RelayFailed = 1
	snap2.CaptureDropped = uint64Ptr(5)
	snap2.DNS.Queries = 30
	snap2.DNS.CacheHits = 24
	snap2.DNS.FreshLatency.Count += 9
	snap2.DNS.FreshLatency.TotalNs += 9 * uint64(100*time.Microsecond)
	snap2.DNS.UpstreamLatency.Count += 1
	snap2.DNS.UpstreamLatency.TotalNs += uint64(20 * time.Millisecond)

	live := LiveContext{
		MaxTCP:           1024,
		MaxUDP:           1024,
		PendingBytes:     4096,
		PendingLimit:     8 << 20,
		OutboundTypes:    map[string]string{"direct": "direct", "proxy": "socks5"},
		DNSUpstreamTypes: map[string]string{"mainland": "system", "remote": "doh"},
	}

	now := base.Add(6 * time.Minute)
	rep1h, err := store.Query(Range1H, now, snap2, live)
	if err != nil {
		t.Fatalf("Query 1h failed: %v", err)
	}
	if len(rep1h.Points) != 12 {
		t.Fatalf("1h points=%d want 12", len(rep1h.Points))
	}
	if rep1h.Summary.TCP.Connections != 20 || rep1h.Summary.TCP.PeakActive != 25 || rep1h.Summary.TCP.ErrorsTotal != 4 {
		t.Fatalf("unexpected TCP summary: %+v", rep1h.Summary.TCP)
	}
	if rep1h.Summary.UDP.Sessions != 3 || rep1h.Summary.UDP.PeakActive != 9 || rep1h.Summary.UDP.Dropped != 5 {
		t.Fatalf("unexpected UDP summary: %+v", rep1h.Summary.UDP)
	}
	if rep1h.Summary.UDP.KernelDropped != nil {
		t.Fatalf("expected nil kernel_dropped, got %d", *rep1h.Summary.UDP.KernelDropped)
	}
	if rep1h.Summary.UDP.CaptureDropped == nil || *rep1h.Summary.UDP.CaptureDropped != 5 {
		t.Fatalf("unexpected capture_dropped: %v", rep1h.Summary.UDP.CaptureDropped)
	}
	if rep1h.Summary.IPv4 != 17 || rep1h.Summary.IPv6 != 6 || rep1h.Summary.IPv6Attempts != 4 || rep1h.Summary.IPv6Fallbacks != 1 {
		t.Fatalf("unexpected dual-stack summary: v4=%d v6=%d att=%d fb=%d", rep1h.Summary.IPv4, rep1h.Summary.IPv6, rep1h.Summary.IPv6Attempts, rep1h.Summary.IPv6Fallbacks)
	}
	if rep1h.Summary.DNS.Queries != 30 || rep1h.Summary.DNS.FreshHits != 22 || rep1h.Summary.DNS.StaleHits != 2 || rep1h.Summary.DNS.HitRate != 80 {
		t.Fatalf("unexpected DNS summary: %+v", rep1h.Summary.DNS)
	}
	if len(rep1h.Summary.Outbounds) != 2 || rep1h.Summary.Outbounds[0].Name != "direct" {
		t.Fatalf("unexpected outbounds: %+v", rep1h.Summary.Outbounds)
	}

	// Verify 24h and 7d point counts.
	rep24h, err := store.Query(Range24H, now, snap2, live)
	if err != nil || len(rep24h.Points) != 24 || rep24h.StepSeconds != 3600 {
		t.Fatalf("unexpected 24h report: err=%v points=%d step=%d", err, len(rep24h.Points), rep24h.StepSeconds)
	}
	rep7d, err := store.Query(Range7D, now, snap2, live)
	if err != nil || len(rep7d.Points) != 28 || rep7d.StepSeconds != 6*3600 {
		t.Fatalf("unexpected 7d report: err=%v points=%d step=%d", err, len(rep7d.Points), rep7d.StepSeconds)
	}

	// Verify session summary stays complete even when uptime exceeds 7 days and sets TrendCapped.
	later := base.Add(10 * 24 * time.Hour)
	repSession, err := store.Query(RangeSession, later, snap2, live)
	if err != nil {
		t.Fatalf("Query session failed: %v", err)
	}
	if !repSession.TrendCapped {
		t.Fatalf("expected TrendCapped=true for uptime > 7d")
	}
	if repSession.Summary.TCP.Connections != 20 {
		t.Fatalf("expected session summary to retain lifetime TCP count 20, got %d", repSession.Summary.TCP.Connections)
	}
}

func TestStoreHandlesClockRollbackAndPrunes(t *testing.T) {
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	store := NewStore(Options{StartedAt: base, RetentionDays: 7})

	// Seed 8 days of slots; pruning should keep within 7 days.
	for d := 0; d < 9; d++ {
		ts := base.Add(time.Duration(d) * 24 * time.Hour)
		store.Collect(ts, Snapshot{TCPConnected: map[string]uint64{"direct": uint64(d + 1)}})
	}
	if len(store.slots) > 7*24*12 {
		t.Fatalf("slots exceeded 7-day cap: %d", len(store.slots))
	}
	// Earliest slot must be within 7 days of last collect.
	last := base.Add(8 * 24 * time.Hour)
	cutoff := alignSlotUnix(last.Add(-7 * 24 * time.Hour))
	if store.slots[0].StartUnix < cutoff {
		t.Fatalf("expired slot retained: start=%d cutoff=%d", store.slots[0].StartUnix, cutoff)
	}

	// Simulate clock rollback by 10 minutes with a counter drop (should not underflow).
	store.Collect(last.Add(-10*time.Minute), Snapshot{TCPConnected: map[string]uint64{"direct": 1}})
	rep, err := store.Query(Range7D, last, Snapshot{TCPConnected: map[string]uint64{"direct": 1}}, LiveContext{})
	if err != nil {
		t.Fatalf("query after rollback failed: %v", err)
	}
	if rep.Summary.TCP.Connections > 100 {
		t.Fatalf("counter underflow detected: %d", rep.Summary.TCP.Connections)
	}
}

func TestParseRange(t *testing.T) {
	if got, err := ParseRange(""); err != nil || got != Range24H {
		t.Fatalf("empty range got (%q, %v)", got, err)
	}
	if _, err := ParseRange("30d"); err == nil {
		t.Fatalf("expected error for invalid range")
	}
}

func TestOutboundFailureRateNoDoubleCount(t *testing.T) {
	base := time.Date(2026, 12, 26, 18, 0, 0, 0, time.UTC)
	store := NewStore(Options{StartedAt: base, RetentionDays: 7})

	snap := Snapshot{
		TCPConnected:             map[string]uint64{"proxy": 1, "direct": 10},
		TCPOutboundFailed:        map[string]uint64{"direct": 1},
		TCPOutboundRelayFailed:   map[string]uint64{"proxy": 1, "direct": 1},
		UDPOpened:                map[string]uint64{"direct": 10},
		UDPOutboundSessionFailed: map[string]uint64{"direct": 2},
	}
	rep, err := store.Query(Range24H, base.Add(time.Minute), snap, LiveContext{})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	byName := make(map[string]OutboundSummary, len(rep.Summary.Outbounds))
	for _, ob := range rep.Summary.Outbounds {
		byName[ob.Name] = ob
	}
	// proxy: 1 TCP opened, 1 relay failed -> failures=1, attempts=1, succeeded=0 -> 0%
	if got := byName["proxy"]; got.Failures != 1 || got.SuccessRate != 0 {
		t.Fatalf("proxy outbound=%+v want failures=1 rate=0", got)
	}
	// direct: 20 opened (10 TCP + 10 UDP), 1 pre-open failure, 3 post-open failures (1 relay + 2 UDP sessions)
	// total failures=4, attempts=21, succeeded=17 -> 17/21 = 80.95%
	if got := byName["direct"]; got.Failures != 4 || got.SuccessRate != 80.95 {
		t.Fatalf("direct outbound=%+v want failures=4 rate=80.95", got)
	}
}
