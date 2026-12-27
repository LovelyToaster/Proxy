package core

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
	"proxy.local/m0/internal/web"
)

func (s *state) Overview() (web.OverviewData, error) {
	rep, err := s.Stats(stats.Range24H)
	if err != nil {
		return web.OverviewData{}, err
	}

	s.mu.Lock()
	activeSnap := make([]connection, 0, len(s.active))
	for _, item := range s.active {
		activeSnap = append(activeSnap, item)
	}
	generation := s.generation
	captureCfg := s.cfg.Capture
	maxTCP := s.cfg.Network.MaxConnections
	dnsMaxEntries := s.cfg.DNS.Cache.MaxEntries
	dnsEngine := s.dns
	s.mu.Unlock()

	now := time.Now()
	activeConns := make([]web.ActiveConn, 0, len(activeSnap))
	for _, item := range activeSnap {
		activeConns = append(activeConns, web.ActiveConn{
			ID:          item.ID,
			Source:      item.Source,
			Destination: item.Destination.String(),
			Outbound:    item.Outbound,
			Duration:    web.FormatDurationChinese(now.Sub(item.Started)),
		})
	}
	sort.Slice(activeConns, func(i, j int) bool { return activeConns[i].ID < activeConns[j].ID })

	summary := rep.Summary
	connected := make(map[string]uint64, len(summary.Outbounds))
	udpOpened := make(map[string]uint64, len(summary.Outbounds))
	for _, ob := range summary.Outbounds {
		if total := ob.TCP + ob.UDP; total > 0 {
			connected[ob.Name] = total
		}
		if ob.UDP > 0 {
			udpOpened[ob.Name] = ob.UDP
		}
	}

	udpLive := s.udp.Stats()
	udp := session.Stats{
		Drops: session.Drops{
			InvalidInput: summary.UDP.Drops.InvalidInput,
			NoRoute:      summary.UDP.Drops.NoRoute,
			SessionLimit: summary.UDP.Drops.SessionLimit,
			QueueFull:    summary.UDP.Drops.QueueFull,
			Budget:       summary.UDP.Drops.Budget,
			SessionExit:  summary.UDP.Drops.SessionExit,
		},
		Failures: session.Failures{
			Open:       summary.UDP.Failures.Open,
			ReplySetup: summary.UDP.Failures.ReplySetup,
			Send:       summary.UDP.Failures.Send,
			Receive:    summary.UDP.Failures.Receive,
			ReplyWrite: summary.UDP.Failures.ReplyWrite,
		},
		PendingBytes:   summary.UDP.PendingBytes,
		PendingLimit:   summary.UDP.PendingLimit,
		BudgetDropped:  summary.UDP.Drops.Budget,
		Active:         udpLive.Active,
		Dropped:        summary.UDP.Dropped,
		Failed:         summary.UDP.FailuresTotal,
		Opened:         udpOpened,
		KernelDropped:  summary.UDP.KernelDropped,
		CaptureDropped: summary.UDP.CaptureDropped,
	}

	driver := captureCfg.Mode
	if driver == "" || driver == "off" {
		driver = "未启用"
	} else {
		switch strings.ToLower(driver) {
		case "windivert":
			driver = "WinDivert"
		case "tproxy":
			driver = "TPROXY"
		case "redirect":
			driver = "Redirect"
		}
	}

	dnsOverview := web.DNSOverview{Enabled: summary.DNS.Enabled}
	if summary.DNS.Enabled || dnsEngine != nil {
		dnsOverview.Enabled = true
		dnsOverview.Queries = summary.DNS.Queries
		dnsOverview.CacheHits = summary.DNS.CacheHits
		dnsOverview.StaleHits = summary.DNS.StaleHits
		dnsOverview.FreshHits = summary.DNS.FreshHits
		dnsOverview.Failures = summary.DNS.Failures
		dnsOverview.Fallbacks = summary.DNS.Fallbacks
		dnsOverview.UncacheableQueries = summary.DNS.UncacheableQueries
		dnsOverview.UncacheableResponses = summary.DNS.UncacheableResponses
		dnsOverview.NegativeNoSOA = summary.DNS.NegativeNoSOA
		dnsOverview.SystemBypass = summary.DNS.SystemBypass
		if dnsEngine != nil {
			dnsOverview.Cached = dnsEngine.Status().Cached
		}
		dnsOverview.MaxEntries = dnsMaxEntries
		if dnsOverview.MaxEntries == 0 {
			dnsOverview.MaxEntries = 4096
		}
		dnsOverview.OtherQueries = summary.DNS.UpstreamQueries
		if summary.DNS.Queries > 0 {
			dnsOverview.HitRate = fmt.Sprintf("%.1f%%", summary.DNS.HitRate)
		} else {
			dnsOverview.HitRate = "0%"
		}
		dnsOverview.Latency = web.DNSLatency{
			OverallMs:  summary.DNS.Latency.OverallMs,
			FreshMs:    summary.DNS.Latency.FreshMs,
			StaleMs:    summary.DNS.Latency.StaleMs,
			UpstreamMs: summary.DNS.Latency.UpstreamMs,
			FailureMs:  summary.DNS.Latency.FailureMs,
		}
		upReqs := make(map[string]uint64, len(summary.DNS.Upstreams))
		for _, u := range summary.DNS.Upstreams {
			if u.Requests > 0 {
				upReqs[u.Name] = u.Requests
			}
		}
		dnsOverview.UpstreamRequests = upReqs
	}

	return web.OverviewData{
		StatsRange:   rep.Range,
		Driver:       driver,
		CaptureState: s.captureState(captureCfg.Mode),
		Scope:        web.ScopeText(captureCfg.Scope, captureCfg.Mode, captureCfg.IPv4, captureCfg.IPv6),
		Generation:   generation,
		ActiveTCP:    len(activeSnap),
		MaxTCP:       maxTCP,
		TCPErrors: web.TCPErrors{
			LimitRejected: summary.TCP.Errors.LimitRejected,
			RoutingFailed: summary.TCP.Errors.RoutingFailed,
			PrepareFailed: summary.TCP.Errors.PrepareFailed,
			DialFailed:    summary.TCP.Errors.DialFailed,
			RelayFailed:   summary.TCP.Errors.RelayFailed,
		},
		Connected:   connected,
		ActiveConns: activeConns,
		UDPStats:    udp,
		DNSStats:    dnsOverview,
	}, nil
}
