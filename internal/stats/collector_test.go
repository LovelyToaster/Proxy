package stats

import (
	"testing"
	"time"
)

func TestFirstCountersAfterEmptySnapshot(t *testing.T) {
	start := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	s := NewStore(Options{StartedAt: start, RetentionDays: 7})
	snap := Snapshot{TCPConnected: map[string]uint64{}, UDPOpened: map[string]uint64{}, DNSEnabled: true, DNS: DNSCounters{Upstreams: map[string]DNSUpstreamCounters{}}}
	s.Collect(start, snap)
	// 调用方复用空映射时，第一次写入不能改变上次采样的基准。
	snap.TCPConnected["direct"] = 3
	snap.UDPOpened["direct"] = 7
	snap.DNS.Upstreams["local"] = DNSUpstreamCounters{Requests: 11}
	r, err := s.Query(Range1H, start.Add(time.Minute), snap, LiveContext{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.TCP.Connections != 3 || r.Summary.UDP.Sessions != 7 || s.slots[0].DNS.Upstreams["local"].Requests != 11 {
		t.Fatalf("first increments: tcp=%d udp=%d upstream=%d", r.Summary.TCP.Connections, r.Summary.UDP.Sessions, s.slots[0].DNS.Upstreams["local"].Requests)
	}
}

func TestCountersAcrossRollbackAndReset(t *testing.T) {
	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	s := NewStore(Options{StartedAt: base, RetentionDays: 7})
	sample := func(n uint64) Snapshot {
		return Snapshot{TCPConnected: map[string]uint64{"direct": n}, UDPOpened: map[string]uint64{"direct": 2 * n}, DNSEnabled: true, DNS: DNSCounters{Queries: 3 * n}}
	}
	for _, step := range []struct {
		minute int
		count  uint64
	}{{4, 10}, {5, 11}, {3, 12}, {6, 0}, {7, 2}} {
		s.Collect(base.Add(time.Duration(step.minute)*time.Minute), sample(step.count))
	}
	r, err := s.Query(Range1H, base.Add(8*time.Minute), sample(2), LiveContext{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.TCP.Connections != 14 || r.Summary.UDP.Sessions != 28 || r.Summary.DNS.Queries != 42 {
		t.Fatalf("unexpected totals tcp=%d udp=%d dns=%d", r.Summary.TCP.Connections, r.Summary.UDP.Sessions, r.Summary.DNS.Queries)
	}
}
