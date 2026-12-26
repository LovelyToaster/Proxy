package stats

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Options struct {
	StartedAt      time.Time
	RetentionDays  int
	PersistEnabled bool
	PersistFile    string
	SyncInterval   time.Duration
}

// Store maintains rolling 5-minute statistics slots and handles persistence.
type Store struct {
	mu             sync.Mutex
	startedAt      time.Time
	retentionDays  int
	persistEnabled bool
	persistFile    string
	syncInterval   time.Duration
	lastSavedAt    time.Time

	slots   []Slot
	prev    Snapshot
	hasPrev bool

	slotTCPPeak    atomic.Int64
	slotUDPPeak    atomic.Int64
	sessionTCPPeak atomic.Int64
	sessionUDPPeak atomic.Int64
	currentTCP     atomic.Int64
	currentUDP     atomic.Int64
}

func NewStore(opts Options) *Store {
	if opts.StartedAt.IsZero() {
		opts.StartedAt = time.Now()
	}
	if opts.RetentionDays < 1 {
		opts.RetentionDays = 7
	}
	return &Store{
		startedAt:      opts.StartedAt,
		retentionDays:  opts.RetentionDays,
		persistEnabled: opts.PersistEnabled,
		persistFile:    opts.PersistFile,
		syncInterval:   opts.SyncInterval,
	}
}

// ObserveTCPActive records the current active TCP connection count without locking.
func (s *Store) ObserveTCPActive(active int) {
	if s == nil {
		return
	}
	v := int64(max(0, active))
	s.currentTCP.Store(v)
	updateMaxAtomic(&s.slotTCPPeak, v)
	updateMaxAtomic(&s.sessionTCPPeak, v)
}

// ObserveUDPActive records the current active UDP session count without locking.
func (s *Store) ObserveUDPActive(active int) {
	if s == nil {
		return
	}
	v := int64(max(0, active))
	s.currentUDP.Store(v)
	updateMaxAtomic(&s.slotUDPPeak, v)
	updateMaxAtomic(&s.sessionUDPPeak, v)
}

func updateMaxAtomic(target *atomic.Int64, value int64) {
	for {
		cur := target.Load()
		if value <= cur {
			return
		}
		if target.CompareAndSwap(cur, value) {
			return
		}
	}
}

// UpdatePolicy updates hot-reloadable persistence settings while retaining history.
func (s *Store) UpdatePolicy(retentionDays int, syncInterval time.Duration, now time.Time) {
	if s == nil {
		return
	}
	if retentionDays < 1 {
		retentionDays = 7
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retentionDays = retentionDays
	s.syncInterval = syncInterval
	s.pruneLocked(now)
}

func alignSlotUnix(t time.Time) int64 {
	u := t.UTC().Unix()
	if u < 0 {
		return 0
	}
	return u - (u % BucketSeconds)
}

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

func (s *Store) ensureSlotLocked(slotUnix int64) *Slot {
	n := len(s.slots)
	if n > 0 && s.slots[n-1].StartUnix == slotUnix {
		return &s.slots[n-1]
	}
	if n > 0 && s.slots[n-1].StartUnix > slotUnix {
		// Clock stepped backward: locate existing slot or insert in sorted order.
		idx := sort.Search(n, func(i int) bool { return s.slots[i].StartUnix >= slotUnix })
		if idx < n && s.slots[idx].StartUnix == slotUnix {
			return &s.slots[idx]
		}
		s.slots = append(s.slots, Slot{})
		copy(s.slots[idx+1:], s.slots[idx:])
		s.slots[idx] = Slot{StartUnix: slotUnix}
		return &s.slots[idx]
	}
	s.slots = append(s.slots, Slot{StartUnix: slotUnix})
	return &s.slots[len(s.slots)-1]
}

func (s *Store) retentionWindowLocked() time.Duration {
	days := s.retentionDays
	if days < 1 {
		days = 7
	}
	return time.Duration(days) * 24 * time.Hour
}

func (s *Store) pruneLocked(now time.Time) {
	if len(s.slots) == 0 {
		return
	}
	cutoff := alignSlotUnix(now.Add(-s.retentionWindowLocked()))
	maxSlots := s.retentionDays * 24 * 12
	keep := 0
	for keep < len(s.slots) && s.slots[keep].StartUnix < cutoff {
		keep++
	}
	if maxSlots > 0 && len(s.slots)-keep > maxSlots {
		keep = len(s.slots) - maxSlots
	}
	if keep > 0 {
		copy(s.slots, s.slots[keep:])
		s.slots = s.slots[:len(s.slots)-keep]
	}
}

func cloneSnapshot(src Snapshot) Snapshot {
	dst := src
	if len(src.TCPConnected) > 0 {
		dst.TCPConnected = make(map[string]uint64, len(src.TCPConnected))
		for k, v := range src.TCPConnected {
			dst.TCPConnected[k] = v
		}
	}
	if len(src.TCPOutboundFailed) > 0 {
		dst.TCPOutboundFailed = make(map[string]uint64, len(src.TCPOutboundFailed))
		for k, v := range src.TCPOutboundFailed {
			dst.TCPOutboundFailed[k] = v
		}
	}
	if len(src.TCPOutboundRelayFailed) > 0 {
		dst.TCPOutboundRelayFailed = make(map[string]uint64, len(src.TCPOutboundRelayFailed))
		for k, v := range src.TCPOutboundRelayFailed {
			dst.TCPOutboundRelayFailed[k] = v
		}
	}
	if len(src.UDPOpened) > 0 {
		dst.UDPOpened = make(map[string]uint64, len(src.UDPOpened))
		for k, v := range src.UDPOpened {
			dst.UDPOpened[k] = v
		}
	}
	if len(src.UDPOutboundFailed) > 0 {
		dst.UDPOutboundFailed = make(map[string]uint64, len(src.UDPOutboundFailed))
		for k, v := range src.UDPOutboundFailed {
			dst.UDPOutboundFailed[k] = v
		}
	}
	if len(src.UDPOutboundSessionFailed) > 0 {
		dst.UDPOutboundSessionFailed = make(map[string]uint64, len(src.UDPOutboundSessionFailed))
		for k, v := range src.UDPOutboundSessionFailed {
			dst.UDPOutboundSessionFailed[k] = v
		}
	}
	if src.KernelDropped != nil {
		v := *src.KernelDropped
		dst.KernelDropped = &v
	}
	if src.CaptureDropped != nil {
		v := *src.CaptureDropped
		dst.CaptureDropped = &v
	}
	if len(src.DNS.Upstreams) > 0 {
		dst.DNS.Upstreams = make(map[string]DNSUpstreamCounters, len(src.DNS.Upstreams))
		for k, v := range src.DNS.Upstreams {
			dst.DNS.Upstreams[k] = v
		}
	}
	return dst
}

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
