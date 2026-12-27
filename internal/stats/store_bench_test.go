package stats

import (
	"testing"
	"time"
)

func BenchmarkStoreReport(b *testing.B) {
	for _, tc := range []struct {
		name    string
		buckets int
	}{{"empty", 0}, {"week", 2016}} {
		b.Run(tc.name, func(b *testing.B) {
			// 7 天图表使用 28 个整六小时区间，选最后一个桶才能包含 2016 个样本。
			now := time.Date(2026, 12, 27, 23, 55, 0, 0, time.UTC)
			s := NewStore(Options{StartedAt: now.Add(-7 * 24 * time.Hour), RetentionDays: 7})
			snap := Snapshot{TCPConnected: map[string]uint64{}}
			for i := 1; i <= tc.buckets; i++ {
				snap.TCPConnected["direct"] = uint64(i)
				s.Collect(now.Add(time.Duration(i-tc.buckets)*5*time.Minute), snap)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r, err := s.Query(Range7D, now, snap, LiveContext{})
				if err != nil || r.Summary.TCP.Connections != uint64(tc.buckets) {
					b.Fatal(err, r.Summary.TCP.Connections)
				}
			}
		})
	}
}
