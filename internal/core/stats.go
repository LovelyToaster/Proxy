package core

import (
	"context"
	"time"

	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
)

func (s *state) statsSnapshot(udp session.Stats) stats.Snapshot {
	s.mu.Lock()
	connected := make(map[string]uint64, len(s.connected))
	for k, v := range s.connected {
		connected[k] = v
	}
	tcpFailed := make(map[string]uint64, len(s.tcpOutboundFailed))
	for k, v := range s.tcpOutboundFailed {
		tcpFailed[k] = v
	}
	tcpRelayFailed := make(map[string]uint64, len(s.tcpOutboundRelayFailed))
	for k, v := range s.tcpOutboundRelayFailed {
		tcpRelayFailed[k] = v
	}
	dnsEngine := s.dns
	s.mu.Unlock()

	tcpErr := s.tcpStats()
	dnsDet := dnsEngine.DetailedStats()
	dnsUpstreams := make(map[string]stats.DNSUpstreamCounters, len(dnsDet.Upstreams))
	for name, u := range dnsDet.Upstreams {
		dnsUpstreams[name] = stats.DNSUpstreamCounters{
			Requests:       u.Requests,
			Failures:       u.Failures,
			LatencyCount:   u.LatencyCount,
			LatencyTotalNs: u.LatencyTotalNs,
		}
	}

	return stats.Snapshot{
		TCPConnected:           connected,
		TCPOutboundFailed:      tcpFailed,
		TCPOutboundRelayFailed: tcpRelayFailed,
		TCPIPv4:                s.tcpIPv4.Load(),
		TCPIPv6:                s.tcpIPv6.Load(),
		IPv6Attempts:           s.ipv6Attempts.Load(),
		IPv6Fallbacks:          s.ipv6Fallbacks.Load(),
		TCPErrors: stats.TCPErrors{
			LimitRejected: tcpErr.LimitRejected,
			RoutingFailed: tcpErr.RoutingFailed,
			PrepareFailed: tcpErr.PrepareFailed,
			DialFailed:    tcpErr.DialFailed,
			RelayFailed:   tcpErr.RelayFailed,
		},
		UDPOpened:                udp.Opened,
		UDPOutboundFailed:        udp.OpenedFailed,
		UDPOutboundSessionFailed: udp.SessionFailed,
		UDPIPv4:                  udp.IPv4Opened,
		UDPIPv6:                  udp.IPv6Opened,
		UDPDrops: stats.UDPDrops{
			InvalidInput: udp.Drops.InvalidInput,
			NoRoute:      udp.Drops.NoRoute,
			SessionLimit: udp.Drops.SessionLimit,
			QueueFull:    udp.Drops.QueueFull,
			Budget:       udp.Drops.Budget,
			SessionExit:  udp.Drops.SessionExit,
		},
		UDPFailures: stats.UDPFailures{
			Open:       udp.Failures.Open,
			ReplySetup: udp.Failures.ReplySetup,
			Send:       udp.Failures.Send,
			Receive:    udp.Failures.Receive,
			ReplyWrite: udp.Failures.ReplyWrite,
		},
		KernelDropped:  udp.KernelDropped,
		CaptureDropped: udp.CaptureDropped,
		DNSEnabled:     dnsDet.Enabled,
		DNS: stats.DNSCounters{
			Queries:              dnsDet.Queries,
			CacheHits:            dnsDet.CacheHits,
			StaleHits:            dnsDet.StaleHits,
			UncacheableQueries:   dnsDet.UncacheableQueries,
			UncacheableResponses: dnsDet.UncacheableResponses,
			NegativeNoSOA:        dnsDet.NegativeNoSOA,
			SystemBypass:         dnsDet.SystemBypass,
			Fallbacks:            dnsDet.Fallbacks,
			Failures:             dnsDet.Failures,
			FreshLatency:         stats.LatencyCounter{Count: dnsDet.FreshLatency.Count, TotalNs: dnsDet.FreshLatency.TotalNs},
			StaleLatency:         stats.LatencyCounter{Count: dnsDet.StaleLatency.Count, TotalNs: dnsDet.StaleLatency.TotalNs},
			UpstreamLatency:      stats.LatencyCounter{Count: dnsDet.UpstreamLatency.Count, TotalNs: dnsDet.UpstreamLatency.TotalNs},
			FailureLatency:       stats.LatencyCounter{Count: dnsDet.FailureLatency.Count, TotalNs: dnsDet.FailureLatency.TotalNs},
			Upstreams:            dnsUpstreams,
		},
	}
}

func (s *state) statsLiveContext(udp session.Stats) stats.LiveContext {
	s.mu.Lock()
	maxTCP := s.cfg.Network.MaxConnections
	maxUDP := s.cfg.Network.MaxUDPSessions
	outTypes := make(map[string]string, len(s.cfg.Outbounds))
	for name, ob := range s.cfg.Outbounds {
		outTypes[name] = ob.Type
	}
	dnsTypes := make(map[string]string, len(s.cfg.DNS.Upstreams))
	for name, up := range s.cfg.DNS.Upstreams {
		dnsTypes[name] = up.Type
	}
	s.mu.Unlock()

	return stats.LiveContext{
		MaxTCP:           maxTCP,
		MaxUDP:           maxUDP,
		PendingBytes:     udp.PendingBytes,
		PendingLimit:     udp.PendingLimit,
		OutboundTypes:    outTypes,
		DNSUpstreamTypes: dnsTypes,
	}
}

func (s *state) Stats(rangeKey string) (stats.Report, error) {
	report, _, err := s.queryStats(rangeKey)
	return report, err
}

// 总览使用本次采样的活跃会话数，避免再次复制整份 UDP 计数。
func (s *state) queryStats(rangeKey string) (stats.Report, int, error) {
	s.sampling.Lock()
	defer s.sampling.Unlock()
	now := time.Now()
	udp := s.udpStats()
	snap := s.statsSnapshot(udp)
	live := s.statsLiveContext(udp)
	store := s.statsStore
	if store == nil {
		store = stats.NewStore(stats.Options{StartedAt: s.startedAt, RetentionDays: 1})
		rangeKey = stats.RangeSession
	}
	report, err := store.Query(rangeKey, now, snap, live)
	return report, udp.Active, err
}

func (s *state) collectStats() time.Time {
	s.sampling.Lock()
	defer s.sampling.Unlock()
	now := time.Now()
	s.statsStore.Collect(now, s.statsSnapshot(s.udpStats()))
	return now
}

func (s *state) autoStats(ctx context.Context) {
	if s.statsStore == nil {
		return
	}
	collectTicker := time.NewTicker(10 * time.Second)
	defer collectTicker.Stop()

	var syncTicker *time.Ticker
	var syncC <-chan time.Time
	resetSync := func() {
		if syncTicker != nil {
			syncTicker.Stop()
			syncTicker = nil
			syncC = nil
		}
		s.mu.Lock()
		persist := s.cfg.Stats.Persist
		s.mu.Unlock()
		if persist.IsEnabled() && persist.SyncInterval > 0 {
			syncTicker = time.NewTicker(persist.SyncInterval)
			syncC = syncTicker.C
		}
	}
	resetSync()
	defer func() {
		if syncTicker != nil {
			syncTicker.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.statsTimer:
			resetSync()
		case <-collectTicker.C:
			s.collectStats()
		case <-syncC:
			now := s.collectStats()
			if err := s.statsStore.Save(now); err != nil {
				logging.Warnf("stats persistence: save failed: %v", err)
			}
		}
	}
}
