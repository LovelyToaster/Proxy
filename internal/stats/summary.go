package stats

import (
	"sort"
)

func (s *Store) buildRangeSummaryLocked(windowStart, endUnix int64, snap Snapshot, live LiveContext) Summary {
	var sum Slot
	sum.Outbounds = make(map[string]OutboundCounters)
	sum.DNS.Upstreams = make(map[string]DNSUpstreamCounters)
	for _, sl := range s.slots {
		if sl.StartUnix < windowStart || sl.StartUnix >= endUnix {
			continue
		}
		sum.TCP += sl.TCP
		sum.UDP += sl.UDP
		if sl.TCPPeak > sum.TCPPeak {
			sum.TCPPeak = sl.TCPPeak
		}
		if sl.UDPPeak > sum.UDPPeak {
			sum.UDPPeak = sl.UDPPeak
		}
		sum.IPv4 += sl.IPv4
		sum.IPv6 += sl.IPv6
		sum.IPv6Attempts += sl.IPv6Attempts
		sum.IPv6Fallbacks += sl.IPv6Fallbacks

		sum.TCPErrors.LimitRejected += sl.TCPErrors.LimitRejected
		sum.TCPErrors.RoutingFailed += sl.TCPErrors.RoutingFailed
		sum.TCPErrors.PrepareFailed += sl.TCPErrors.PrepareFailed
		sum.TCPErrors.DialFailed += sl.TCPErrors.DialFailed
		sum.TCPErrors.RelayFailed += sl.TCPErrors.RelayFailed

		sum.UDPDrops.InvalidInput += sl.UDPDrops.InvalidInput
		sum.UDPDrops.NoRoute += sl.UDPDrops.NoRoute
		sum.UDPDrops.SessionLimit += sl.UDPDrops.SessionLimit
		sum.UDPDrops.QueueFull += sl.UDPDrops.QueueFull
		sum.UDPDrops.Budget += sl.UDPDrops.Budget
		sum.UDPDrops.SessionExit += sl.UDPDrops.SessionExit

		sum.UDPFailures.Open += sl.UDPFailures.Open
		sum.UDPFailures.ReplySetup += sl.UDPFailures.ReplySetup
		sum.UDPFailures.Send += sl.UDPFailures.Send
		sum.UDPFailures.Receive += sl.UDPFailures.Receive
		sum.UDPFailures.ReplyWrite += sl.UDPFailures.ReplyWrite

		if sl.HasKernelDropped {
			sum.HasKernelDropped = true
			sum.KernelDropped += sl.KernelDropped
		}
		if sl.HasCaptureDropped {
			sum.HasCaptureDropped = true
			sum.CaptureDropped += sl.CaptureDropped
		}
		for name, ob := range sl.Outbounds {
			cur := sum.Outbounds[name]
			cur.TCP += ob.TCP
			cur.UDP += ob.UDP
			cur.Failures += ob.Failures
			cur.PostFailures += ob.PostFailures
			sum.Outbounds[name] = cur
		}
		addDNSCounters(&sum.DNS, sl.DNS)
	}

	var kernelPtr, capturePtr *uint64
	if sum.HasKernelDropped || snap.KernelDropped != nil {
		v := sum.KernelDropped
		kernelPtr = &v
	}
	if sum.HasCaptureDropped || snap.CaptureDropped != nil {
		v := sum.CaptureDropped
		capturePtr = &v
	}

	return assembleSummary(sum, snap.DNSEnabled, kernelPtr, capturePtr, live)
}

func buildSessionSummary(snap Snapshot, live LiveContext, tcpPeak, udpPeak int) Summary {
	var sum Slot
	sum.TCPPeak = tcpPeak
	sum.UDPPeak = udpPeak
	sum.IPv4 = snap.TCPIPv4 + snap.UDPIPv4
	sum.IPv6 = snap.TCPIPv6 + snap.UDPIPv6
	sum.IPv6Attempts = snap.IPv6Attempts
	sum.IPv6Fallbacks = snap.IPv6Fallbacks
	sum.TCPErrors = snap.TCPErrors
	sum.UDPDrops = snap.UDPDrops
	sum.UDPFailures = snap.UDPFailures
	sum.Outbounds = make(map[string]OutboundCounters)
	for name, n := range snap.TCPConnected {
		sum.TCP += n
		ob := sum.Outbounds[name]
		ob.TCP += n
		sum.Outbounds[name] = ob
	}
	for name, n := range snap.TCPOutboundFailed {
		ob := sum.Outbounds[name]
		ob.Failures += n
		sum.Outbounds[name] = ob
	}
	for name, n := range snap.TCPOutboundRelayFailed {
		ob := sum.Outbounds[name]
		ob.PostFailures += n
		sum.Outbounds[name] = ob
	}
	for name, n := range snap.UDPOpened {
		sum.UDP += n
		ob := sum.Outbounds[name]
		ob.UDP += n
		sum.Outbounds[name] = ob
	}
	for name, n := range snap.UDPOutboundFailed {
		ob := sum.Outbounds[name]
		ob.Failures += n
		sum.Outbounds[name] = ob
	}
	for name, n := range snap.UDPOutboundSessionFailed {
		ob := sum.Outbounds[name]
		ob.PostFailures += n
		sum.Outbounds[name] = ob
	}
	sum.DNS = snap.DNS
	return assembleSummary(sum, snap.DNSEnabled, snap.KernelDropped, snap.CaptureDropped, live)
}

func addDNSCounters(dst *DNSCounters, src DNSCounters) {
	dst.Queries += src.Queries
	dst.CacheHits += src.CacheHits
	dst.StaleHits += src.StaleHits
	dst.UncacheableQueries += src.UncacheableQueries
	dst.UncacheableResponses += src.UncacheableResponses
	dst.NegativeNoSOA += src.NegativeNoSOA
	dst.SystemBypass += src.SystemBypass
	dst.Fallbacks += src.Fallbacks
	dst.Failures += src.Failures
	dst.FreshLatency.Count += src.FreshLatency.Count
	dst.FreshLatency.TotalNs += src.FreshLatency.TotalNs
	dst.StaleLatency.Count += src.StaleLatency.Count
	dst.StaleLatency.TotalNs += src.StaleLatency.TotalNs
	dst.UpstreamLatency.Count += src.UpstreamLatency.Count
	dst.UpstreamLatency.TotalNs += src.UpstreamLatency.TotalNs
	dst.FailureLatency.Count += src.FailureLatency.Count
	dst.FailureLatency.TotalNs += src.FailureLatency.TotalNs
	for name, u := range src.Upstreams {
		if dst.Upstreams == nil {
			dst.Upstreams = make(map[string]DNSUpstreamCounters)
		}
		cur := dst.Upstreams[name]
		cur.Requests += u.Requests
		cur.Failures += u.Failures
		cur.LatencyCount += u.LatencyCount
		cur.LatencyTotalNs += u.LatencyTotalNs
		dst.Upstreams[name] = cur
	}
}

func assembleSummary(sum Slot, dnsEnabled bool, kernelDropped, captureDropped *uint64, live LiveContext) Summary {
	outbounds := buildOutboundSummaries(sum.Outbounds, live.OutboundTypes)
	dnsUpstreams := buildDNSUpstreamSummaries(sum.DNS.Upstreams, live.DNSUpstreamTypes)

	freshHits := uint64(0)
	if sum.DNS.CacheHits >= sum.DNS.StaleHits {
		freshHits = sum.DNS.CacheHits - sum.DNS.StaleHits
	}
	upstreamQueries := uint64(0)
	if resolved := sum.DNS.CacheHits + sum.DNS.Failures; sum.DNS.Queries > resolved {
		upstreamQueries = sum.DNS.Queries - resolved
	}
	totalLatCnt := sum.DNS.FreshLatency.Count + sum.DNS.StaleLatency.Count + sum.DNS.UpstreamLatency.Count + sum.DNS.FailureLatency.Count
	totalLatNs := sum.DNS.FreshLatency.TotalNs + sum.DNS.StaleLatency.TotalNs + sum.DNS.UpstreamLatency.TotalNs + sum.DNS.FailureLatency.TotalNs

	return Summary{
		TCP: TCPSummary{
			Connections:    sum.TCP,
			PeakActive:     sum.TCPPeak,
			MaxConnections: live.MaxTCP,
			ErrorsTotal:    sum.TCPErrors.Total(),
			Errors:         sum.TCPErrors,
		},
		UDP: UDPSummary{
			Sessions:       sum.UDP,
			PeakActive:     sum.UDPPeak,
			MaxSessions:    live.MaxUDP,
			Dropped:        sum.UDPDrops.Total(),
			Drops:          sum.UDPDrops,
			FailuresTotal:  sum.UDPFailures.Total(),
			Failures:       sum.UDPFailures,
			PendingBytes:   live.PendingBytes,
			PendingLimit:   live.PendingLimit,
			KernelDropped:  kernelDropped,
			CaptureDropped: captureDropped,
		},
		DNS: DNSSummary{
			Enabled:              dnsEnabled || sum.DNS.Queries > 0,
			Queries:              sum.DNS.Queries,
			CacheHits:            sum.DNS.CacheHits,
			FreshHits:            freshHits,
			StaleHits:            sum.DNS.StaleHits,
			UpstreamQueries:      upstreamQueries,
			Failures:             sum.DNS.Failures,
			Fallbacks:            sum.DNS.Fallbacks,
			HitRate:              roundPercent(sum.DNS.CacheHits, sum.DNS.Queries),
			UncacheableQueries:   sum.DNS.UncacheableQueries,
			UncacheableResponses: sum.DNS.UncacheableResponses,
			NegativeNoSOA:        sum.DNS.NegativeNoSOA,
			SystemBypass:         sum.DNS.SystemBypass,
			Latency: DNSLatency{
				OverallMs:  roundMs(totalLatNs, totalLatCnt),
				FreshMs:    roundMs(sum.DNS.FreshLatency.TotalNs, sum.DNS.FreshLatency.Count),
				StaleMs:    roundMs(sum.DNS.StaleLatency.TotalNs, sum.DNS.StaleLatency.Count),
				UpstreamMs: roundMs(sum.DNS.UpstreamLatency.TotalNs, sum.DNS.UpstreamLatency.Count),
				FailureMs:  roundMs(sum.DNS.FailureLatency.TotalNs, sum.DNS.FailureLatency.Count),
			},
			Upstreams: dnsUpstreams,
		},
		IPv4:          sum.IPv4,
		IPv6:          sum.IPv6,
		IPv6Attempts:  sum.IPv6Attempts,
		IPv6Fallbacks: sum.IPv6Fallbacks,
		Outbounds:     outbounds,
	}
}

func buildOutboundSummaries(counters map[string]OutboundCounters, types map[string]string) []OutboundSummary {
	seen := make(map[string]struct{}, len(counters)+len(types))
	for name := range counters {
		seen[name] = struct{}{}
	}
	for name := range types {
		seen[name] = struct{}{}
	}
	out := make([]OutboundSummary, 0, len(seen))
	for name := range seen {
		c := counters[name]
		opened := c.TCP + c.UDP
		totalFailures := c.Failures + c.PostFailures
		attempts := opened + c.Failures
		rate := 100.0
		if attempts > 0 {
			succeeded := uint64(0)
			if opened > c.PostFailures {
				succeeded = opened - c.PostFailures
			}
			rate = roundPercent(succeeded, attempts)
		}
		out = append(out, OutboundSummary{
			Name:        name,
			Type:        types[name],
			TCP:         c.TCP,
			UDP:         c.UDP,
			Failures:    totalFailures,
			SuccessRate: rate,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := out[i].TCP+out[i].UDP, out[j].TCP+out[j].UDP
		if ti != tj {
			return ti > tj
		}
		if out[i].Failures != out[j].Failures {
			return out[i].Failures > out[j].Failures
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func buildDNSUpstreamSummaries(counters map[string]DNSUpstreamCounters, types map[string]string) []DNSUpstreamSummary {
	seen := make(map[string]struct{}, len(counters)+len(types))
	for name := range counters {
		seen[name] = struct{}{}
	}
	for name := range types {
		seen[name] = struct{}{}
	}
	out := make([]DNSUpstreamSummary, 0, len(seen))
	for name := range seen {
		c := counters[name]
		out = append(out, DNSUpstreamSummary{
			Name:       name,
			Type:       types[name],
			Requests:   c.Requests,
			Failures:   c.Failures,
			AvgLatency: roundMs(c.LatencyTotalNs, c.LatencyCount),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Requests != out[j].Requests {
			return out[i].Requests > out[j].Requests
		}
		return out[i].Name < out[j].Name
	})
	return out
}
