package stats

import (
	"time"
)

// Query refreshes the current slot from snap and builds a Report for the requested range.
func (s *Store) Query(rangeKey string, now time.Time, snap Snapshot, live LiveContext) (Report, error) {
	normalized, err := ParseRange(rangeKey)
	if err != nil {
		return Report{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.collectLocked(now, snap)

	var lastSaved *time.Time
	if !s.lastSavedAt.IsZero() {
		t := s.lastSavedAt
		lastSaved = &t
	}

	report := Report{
		Range:          normalized,
		StartedAt:      s.startedAt,
		SampledAt:      now,
		LastSavedAt:    lastSaved,
		RetentionDays:  s.retentionDays,
		PersistEnabled: s.persistEnabled,
	}

	retention := s.retentionWindowLocked()
	currentSlot := alignSlotUnix(now)
	var windowStart int64
	var stepSeconds int64

	switch normalized {
	case Range1H:
		stepSeconds = BucketSeconds // 5m, 12 points
		windowStart = currentSlot - 11*BucketSeconds
	case Range24H:
		stepSeconds = 3600 // 1h, 24 points
		alignedHour := currentSlot - (currentSlot % stepSeconds)
		windowStart = alignedHour - 23*stepSeconds
	case Range7D:
		stepSeconds = 6 * 3600 // 6h, 28 points
		aligned6H := currentSlot - (currentSlot % stepSeconds)
		windowStart = aligned6H - 27*stepSeconds
	case RangeSession:
		uptime := now.Sub(s.startedAt)
		if uptime > retention {
			report.TrendCapped = true
			uptime = retention
		}
		switch {
		case uptime <= 2*time.Hour:
			stepSeconds = BucketSeconds
		case uptime <= 48*time.Hour:
			stepSeconds = 3600
		default:
			stepSeconds = 6 * 3600
		}
		trendStart := s.startedAt
		if report.TrendCapped {
			trendStart = now.Add(-retention)
		}
		alignedEnd := currentSlot - (currentSlot % stepSeconds)
		alignedStart := trendStart.UTC().Unix() - (trendStart.UTC().Unix() % stepSeconds)
		if alignedStart > alignedEnd {
			alignedStart = alignedEnd
		}
		windowStart = alignedStart
	}

	report.StepSeconds = int(stepSeconds)
	endUnix := currentSlot + BucketSeconds
	report.Points = s.buildPointsLocked(windowStart, currentSlot, stepSeconds)

	if normalized == RangeSession {
		report.Summary = buildSessionSummary(snap, live, int(s.sessionTCPPeak.Load()), int(s.sessionUDPPeak.Load()))
	} else {
		report.Summary = s.buildRangeSummaryLocked(windowStart, endUnix, snap, live)
	}
	return report, nil
}

func (s *Store) buildPointsLocked(windowStart, currentSlot, stepSeconds int64) []Point {
	alignedEnd := currentSlot - (currentSlot % stepSeconds)
	if windowStart > alignedEnd {
		windowStart = alignedEnd
	}
	count := int((alignedEnd-windowStart)/stepSeconds) + 1
	if count < 1 {
		count = 1
	}
	if count > 256 {
		count = 256
		windowStart = alignedEnd - int64(count-1)*stepSeconds
	}

	type acc struct {
		tcp         uint64
		udp         uint64
		tcpPeak     int
		udpPeak     int
		dnsQueries  uint64
		dnsHits     uint64
		freshLat    LatencyCounter
		staleLat    LatencyCounter
		upstreamLat LatencyCounter
		failureLat  LatencyCounter
		tcpErrors   uint64
		udpDropped  uint64
		udpFailures uint64
		dnsFailures uint64
	}
	buckets := make([]acc, count)
	endLimit := alignedEnd + stepSeconds
	for _, sl := range s.slots {
		if sl.StartUnix < windowStart || sl.StartUnix >= endLimit {
			continue
		}
		idx := int((sl.StartUnix - windowStart) / stepSeconds)
		if idx < 0 || idx >= count {
			continue
		}
		b := &buckets[idx]
		b.tcp += sl.TCP
		b.udp += sl.UDP
		if sl.TCPPeak > b.tcpPeak {
			b.tcpPeak = sl.TCPPeak
		}
		if sl.UDPPeak > b.udpPeak {
			b.udpPeak = sl.UDPPeak
		}
		b.dnsQueries += sl.DNS.Queries
		b.dnsHits += sl.DNS.CacheHits
		b.freshLat.Count += sl.DNS.FreshLatency.Count
		b.freshLat.TotalNs += sl.DNS.FreshLatency.TotalNs
		b.staleLat.Count += sl.DNS.StaleLatency.Count
		b.staleLat.TotalNs += sl.DNS.StaleLatency.TotalNs
		b.upstreamLat.Count += sl.DNS.UpstreamLatency.Count
		b.upstreamLat.TotalNs += sl.DNS.UpstreamLatency.TotalNs
		b.failureLat.Count += sl.DNS.FailureLatency.Count
		b.failureLat.TotalNs += sl.DNS.FailureLatency.TotalNs
		b.tcpErrors += sl.TCPErrors.Total()
		b.udpDropped += sl.UDPDrops.Total()
		b.udpFailures += sl.UDPFailures.Total()
		b.dnsFailures += sl.DNS.Failures
	}

	points := make([]Point, count)
	for i := range count {
		b := buckets[i]
		totalLatCnt := b.freshLat.Count + b.staleLat.Count + b.upstreamLat.Count + b.failureLat.Count
		totalLatNs := b.freshLat.TotalNs + b.staleLat.TotalNs + b.upstreamLat.TotalNs + b.failureLat.TotalNs
		points[i] = Point{
			Timestamp:            time.Unix(windowStart+int64(i)*stepSeconds, 0).UTC(),
			TCP:                  b.tcp,
			UDP:                  b.udp,
			TCPPeak:              b.tcpPeak,
			UDPPeak:              b.udpPeak,
			DNSQueries:           b.dnsQueries,
			DNSHitRate:           roundPercent(b.dnsHits, b.dnsQueries),
			DNSLatencyOverallMs:  roundMs(totalLatNs, totalLatCnt),
			DNSLatencyUpstreamMs: roundMs(b.upstreamLat.TotalNs, b.upstreamLat.Count),
			DNSLatencyFreshMs:    roundMs(b.freshLat.TotalNs, b.freshLat.Count),
			TCPErrors:            b.tcpErrors,
			UDPDropped:           b.udpDropped,
			UDPFailures:          b.udpFailures,
			DNSFailures:          b.dnsFailures,
		}
	}
	return points
}
