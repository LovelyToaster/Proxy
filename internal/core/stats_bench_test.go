package core

import (
	"testing"
	"time"

	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
)

func BenchmarkOverview(b *testing.B) {
	s := &state{startedAt: time.Now(), udp: session.NewUDP(nil), connected: map[string]uint64{"direct": 7}}
	defer s.udp.Close()
	s.statsStore = stats.NewStore(stats.Options{StartedAt: s.startedAt, RetentionDays: 7})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := s.Overview()
		if err != nil || r.Connected["direct"] != 7 {
			b.Fatal(err, r.Connected)
		}
	}
}
