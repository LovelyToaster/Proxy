package stats

import (
	"maps"
	"time"
)

func diffCounter(cur, prev uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return 0
}

// Collect ingests deltas from a monotonic process-lifetime snapshot into the current 5-minute slot.
func (s *Store) Collect(now time.Time, snap Snapshot) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.collectLocked(now, snap)
}

func (s *Store) collectLocked(now time.Time, snap Snapshot) {
	slotUnix := alignSlotUnix(now)
	slot := s.ensureSlotLocked(slotUnix)

	tcpPeak := int(s.slotTCPPeak.Swap(s.currentTCP.Load()))
	udpPeak := int(s.slotUDPPeak.Swap(s.currentUDP.Load()))
	if tcpPeak > slot.TCPPeak {
		slot.TCPPeak = tcpPeak
	}
	if udpPeak > slot.UDPPeak {
		slot.UDPPeak = udpPeak
	}

	var prev Snapshot
	if s.hasPrev {
		prev = s.prev
	}

	if snap.KernelDropped != nil {
		slot.HasKernelDropped = true
		if prev.KernelDropped != nil {
			slot.KernelDropped += diffCounter(*snap.KernelDropped, *prev.KernelDropped)
		} else {
			slot.KernelDropped += *snap.KernelDropped
		}
	}
	if snap.CaptureDropped != nil {
		slot.HasCaptureDropped = true
		if prev.CaptureDropped != nil {
			slot.CaptureDropped += diffCounter(*snap.CaptureDropped, *prev.CaptureDropped)
		} else {
			slot.CaptureDropped += *snap.CaptureDropped
		}
	}

	var tcpDelta, udpDelta uint64
	for name, cur := range snap.TCPConnected {
		d := diffCounter(cur, prev.TCPConnected[name])
		if d > 0 {
			tcpDelta += d
			ob := slot.ensureOutbound(name)
			ob.TCP += d
			slot.Outbounds[name] = ob
		}
	}
	for name, cur := range snap.TCPOutboundFailed {
		d := diffCounter(cur, prev.TCPOutboundFailed[name])
		if d > 0 {
			ob := slot.ensureOutbound(name)
			ob.Failures += d
			slot.Outbounds[name] = ob
		}
	}
	for name, cur := range snap.TCPOutboundRelayFailed {
		d := diffCounter(cur, prev.TCPOutboundRelayFailed[name])
		if d > 0 {
			ob := slot.ensureOutbound(name)
			ob.PostFailures += d
			slot.Outbounds[name] = ob
		}
	}
	for name, cur := range snap.UDPOpened {
		d := diffCounter(cur, prev.UDPOpened[name])
		if d > 0 {
			udpDelta += d
			ob := slot.ensureOutbound(name)
			ob.UDP += d
			slot.Outbounds[name] = ob
		}
	}
	for name, cur := range snap.UDPOutboundFailed {
		d := diffCounter(cur, prev.UDPOutboundFailed[name])
		if d > 0 {
			ob := slot.ensureOutbound(name)
			ob.Failures += d
			slot.Outbounds[name] = ob
		}
	}
	for name, cur := range snap.UDPOutboundSessionFailed {
		d := diffCounter(cur, prev.UDPOutboundSessionFailed[name])
		if d > 0 {
			ob := slot.ensureOutbound(name)
			ob.PostFailures += d
			slot.Outbounds[name] = ob
		}
	}

	slot.TCP += tcpDelta
	slot.UDP += udpDelta
	slot.IPv4 += diffCounter(snap.TCPIPv4, prev.TCPIPv4) + diffCounter(snap.UDPIPv4, prev.UDPIPv4)
	slot.IPv6 += diffCounter(snap.TCPIPv6, prev.TCPIPv6) + diffCounter(snap.UDPIPv6, prev.UDPIPv6)
	slot.IPv6Attempts += diffCounter(snap.IPv6Attempts, prev.IPv6Attempts)
	slot.IPv6Fallbacks += diffCounter(snap.IPv6Fallbacks, prev.IPv6Fallbacks)

	slot.TCPErrors.LimitRejected += diffCounter(snap.TCPErrors.LimitRejected, prev.TCPErrors.LimitRejected)
	slot.TCPErrors.RoutingFailed += diffCounter(snap.TCPErrors.RoutingFailed, prev.TCPErrors.RoutingFailed)
	slot.TCPErrors.PrepareFailed += diffCounter(snap.TCPErrors.PrepareFailed, prev.TCPErrors.PrepareFailed)
	slot.TCPErrors.DialFailed += diffCounter(snap.TCPErrors.DialFailed, prev.TCPErrors.DialFailed)
	slot.TCPErrors.RelayFailed += diffCounter(snap.TCPErrors.RelayFailed, prev.TCPErrors.RelayFailed)

	slot.UDPDrops.InvalidInput += diffCounter(snap.UDPDrops.InvalidInput, prev.UDPDrops.InvalidInput)
	slot.UDPDrops.NoRoute += diffCounter(snap.UDPDrops.NoRoute, prev.UDPDrops.NoRoute)
	slot.UDPDrops.SessionLimit += diffCounter(snap.UDPDrops.SessionLimit, prev.UDPDrops.SessionLimit)
	slot.UDPDrops.QueueFull += diffCounter(snap.UDPDrops.QueueFull, prev.UDPDrops.QueueFull)
	slot.UDPDrops.Budget += diffCounter(snap.UDPDrops.Budget, prev.UDPDrops.Budget)
	slot.UDPDrops.SessionExit += diffCounter(snap.UDPDrops.SessionExit, prev.UDPDrops.SessionExit)

	slot.UDPFailures.Open += diffCounter(snap.UDPFailures.Open, prev.UDPFailures.Open)
	slot.UDPFailures.ReplySetup += diffCounter(snap.UDPFailures.ReplySetup, prev.UDPFailures.ReplySetup)
	slot.UDPFailures.Send += diffCounter(snap.UDPFailures.Send, prev.UDPFailures.Send)
	slot.UDPFailures.Receive += diffCounter(snap.UDPFailures.Receive, prev.UDPFailures.Receive)
	slot.UDPFailures.ReplyWrite += diffCounter(snap.UDPFailures.ReplyWrite, prev.UDPFailures.ReplyWrite)

	slot.DNS.Queries += diffCounter(snap.DNS.Queries, prev.DNS.Queries)
	slot.DNS.CacheHits += diffCounter(snap.DNS.CacheHits, prev.DNS.CacheHits)
	slot.DNS.StaleHits += diffCounter(snap.DNS.StaleHits, prev.DNS.StaleHits)
	slot.DNS.UncacheableQueries += diffCounter(snap.DNS.UncacheableQueries, prev.DNS.UncacheableQueries)
	slot.DNS.UncacheableResponses += diffCounter(snap.DNS.UncacheableResponses, prev.DNS.UncacheableResponses)
	slot.DNS.NegativeNoSOA += diffCounter(snap.DNS.NegativeNoSOA, prev.DNS.NegativeNoSOA)
	slot.DNS.SystemBypass += diffCounter(snap.DNS.SystemBypass, prev.DNS.SystemBypass)
	slot.DNS.Fallbacks += diffCounter(snap.DNS.Fallbacks, prev.DNS.Fallbacks)
	slot.DNS.Failures += diffCounter(snap.DNS.Failures, prev.DNS.Failures)

	slot.DNS.FreshLatency.Count += diffCounter(snap.DNS.FreshLatency.Count, prev.DNS.FreshLatency.Count)
	slot.DNS.FreshLatency.TotalNs += diffCounter(snap.DNS.FreshLatency.TotalNs, prev.DNS.FreshLatency.TotalNs)
	slot.DNS.StaleLatency.Count += diffCounter(snap.DNS.StaleLatency.Count, prev.DNS.StaleLatency.Count)
	slot.DNS.StaleLatency.TotalNs += diffCounter(snap.DNS.StaleLatency.TotalNs, prev.DNS.StaleLatency.TotalNs)
	slot.DNS.UpstreamLatency.Count += diffCounter(snap.DNS.UpstreamLatency.Count, prev.DNS.UpstreamLatency.Count)
	slot.DNS.UpstreamLatency.TotalNs += diffCounter(snap.DNS.UpstreamLatency.TotalNs, prev.DNS.UpstreamLatency.TotalNs)
	slot.DNS.FailureLatency.Count += diffCounter(snap.DNS.FailureLatency.Count, prev.DNS.FailureLatency.Count)
	slot.DNS.FailureLatency.TotalNs += diffCounter(snap.DNS.FailureLatency.TotalNs, prev.DNS.FailureLatency.TotalNs)

	for name, cur := range snap.DNS.Upstreams {
		p := prev.DNS.Upstreams[name]
		dReq := diffCounter(cur.Requests, p.Requests)
		dFail := diffCounter(cur.Failures, p.Failures)
		dCnt := diffCounter(cur.LatencyCount, p.LatencyCount)
		dNs := diffCounter(cur.LatencyTotalNs, p.LatencyTotalNs)
		if dReq > 0 || dFail > 0 || dCnt > 0 || dNs > 0 {
			if slot.DNS.Upstreams == nil {
				slot.DNS.Upstreams = make(map[string]DNSUpstreamCounters)
			}
			u := slot.DNS.Upstreams[name]
			u.Requests += dReq
			u.Failures += dFail
			u.LatencyCount += dCnt
			u.LatencyTotalNs += dNs
			slot.DNS.Upstreams[name] = u
		}
	}

	s.prev = cloneSnapshot(snap)
	s.hasPrev = true
	s.pruneLocked(now)
}

func (sl *Slot) ensureOutbound(name string) OutboundCounters {
	if sl.Outbounds == nil {
		sl.Outbounds = make(map[string]OutboundCounters)
	}
	return sl.Outbounds[name]
}

// 空映射也不能与调用方共享。前一次采样只读取计数，空映射用 nil 表示。
func cloneCounters[V any](src map[string]V) map[string]V {
	if len(src) == 0 {
		return nil
	}
	return maps.Clone(src)
}

func cloneSnapshot(src Snapshot) Snapshot {
	dst := src
	dst.TCPConnected = cloneCounters(src.TCPConnected)
	dst.TCPOutboundFailed = cloneCounters(src.TCPOutboundFailed)
	dst.TCPOutboundRelayFailed = cloneCounters(src.TCPOutboundRelayFailed)
	dst.UDPOpened = cloneCounters(src.UDPOpened)
	dst.UDPOutboundFailed = cloneCounters(src.UDPOutboundFailed)
	dst.UDPOutboundSessionFailed = cloneCounters(src.UDPOutboundSessionFailed)
	dst.DNS.Upstreams = cloneCounters(src.DNS.Upstreams)
	if src.KernelDropped != nil {
		v := *src.KernelDropped
		dst.KernelDropped = &v
	}
	if src.CaptureDropped != nil {
		v := *src.CaptureDropped
		dst.CaptureDropped = &v
	}
	return dst
}
