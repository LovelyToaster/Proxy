package dnsengine

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkCacheGetHit(b *testing.B) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for _, algo := range []string{"arc", "lru"} {
		for _, mode := range []string{"fresh", "stale"} {
			b.Run(fmt.Sprintf("algo=%s/mode=%s", algo, mode), func(b *testing.B) {
				stale := staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5}
				c := newCacheWithOptions(cacheOptions{
					algorithm:   algo,
					maxEntries:  4096,
					negativeTTL: 60,
					stale:       stale,
				})
				fixtures := make([]cacheFixture, 1024)
				for i := range fixtures {
					fixtures[i] = makeCacheFixture(fmt.Sprintf("hit-%d.test.", i), 60, false)
					c.put(fixtures[i].key, fixtures[i].resp, t0)
				}
				queryTime := t0.Add(10 * time.Second)
				wantState := entryFresh
				if mode == "stale" {
					queryTime = t0.Add(120 * time.Second)
					wantState = entryStale
				}
				b.ReportAllocs()
				i := 0
				for b.Loop() {
					f := fixtures[i&1023]
					i++
					_, st := c.get(f.key, f.req, queryTime)
					if st != wantState {
						b.Fatalf("state=%v want=%v", st, wantState)
					}
				}
			})
		}
	}
}

func BenchmarkCachePutNormal(b *testing.B) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	fixtures := make([]cacheFixture, 1024)
	for i := range fixtures {
		fixtures[i] = makeCacheFixture(fmt.Sprintf("norm-%d.test.", i), 3600, false)
	}
	for _, algo := range []string{"arc", "lru"} {
		b.Run(fmt.Sprintf("algo=%s/overwrite", algo), func(b *testing.B) {
			c := newCacheWithOptions(cacheOptions{
				algorithm:   algo,
				maxEntries:  4096,
				negativeTTL: 60,
			})
			for _, f := range fixtures {
				c.put(f.key, f.resp, t0)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				f := fixtures[i&1023]
				i++
				c.put(f.key, f.resp, t0.Add(time.Duration(i)*time.Millisecond))
			}
		})
	}
}

func BenchmarkCachePutPressure(b *testing.B) {
	const (
		capacity = 4096
		inserts  = 512
	)
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(65 * time.Second)

	// Prebuild new fixtures once outside the timed loop.
	newFixtures := make([]cacheFixture, inserts)
	for i := range inserts {
		newFixtures[i] = makeCacheFixture(fmt.Sprintf("press-new-%d.test.", i), 3600, false)
	}

	patterns := []expiredPattern{patternAllValid, patternOldest, patternEvery4, patternNewest}
	for _, algo := range []string{"arc", "lru"} {
		for _, pattern := range patterns {
			// Prebuild initial fill fixtures once per pattern.
			expCount := capacity / 4
			fillFixtures := make([]cacheFixture, capacity)
			validIndices := make([]int, 0, capacity)
			for i := range capacity {
				isExp := false
				switch pattern {
				case patternOldest:
					isExp = i < expCount
				case patternEvery4:
					isExp = i%4 == 0
				case patternNewest:
					isExp = i >= capacity-expCount
				}
				if isExp {
					fillFixtures[i] = makeCacheFixture(fmt.Sprintf("fill-exp-%d.test.", i), 60, true)
				} else {
					fillFixtures[i] = makeCacheFixture(fmt.Sprintf("fill-val-%d.test.", i), 3600, false)
					validIndices = append(validIndices, i)
				}
			}

			b.Run(fmt.Sprintf("algo=%s/pattern=%s", algo, pattern), func(b *testing.B) {
				b.ReportAllocs()
				var totalKept int64
				var totalOps int64
				for b.Loop() {
					b.StopTimer()
					c := newCacheWithOptions(cacheOptions{
						algorithm:   algo,
						maxEntries:  capacity,
						negativeTTL: 60,
					})
					for _, f := range fillFixtures {
						c.put(f.key, f.resp, t0)
					}
					b.StartTimer()
					for _, nf := range newFixtures {
						c.put(nf.key, nf.resp, t1)
					}
					b.StopTimer()
					kept := 0
					for _, idx := range validIndices {
						f := fillFixtures[idx]
						if _, st := c.get(f.key, f.req, t1); st != entryMiss {
							kept++
						}
					}
					totalKept += int64(kept)
					totalOps++
					b.StartTimer()
				}
				if totalOps > 0 {
					b.ReportMetric(float64(totalKept)/float64(totalOps), "valid-kept")
					b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(totalOps*inserts), "ns/insert")
				}
			})
		}

		// Hot/cold T2 mix under pressure.
		b.Run(fmt.Sprintf("algo=%s/pattern=hot-cold-t2", algo), func(b *testing.B) {
			const hotCount = 2048
			fillFixtures := make([]cacheFixture, capacity)
			for i := range capacity {
				if i < hotCount {
					fillFixtures[i] = makeCacheFixture(fmt.Sprintf("hc-hot-%d.test.", i), 3600, false)
				} else if i < hotCount+1024 {
					fillFixtures[i] = makeCacheFixture(fmt.Sprintf("hc-exp-%d.test.", i), 60, true)
				} else {
					fillFixtures[i] = makeCacheFixture(fmt.Sprintf("hc-cold-%d.test.", i), 3600, false)
				}
			}
			b.ReportAllocs()
			var totalKept int64
			var totalOps int64
			for b.Loop() {
				b.StopTimer()
				c := newCacheWithOptions(cacheOptions{
					algorithm:   algo,
					maxEntries:  capacity,
					negativeTTL: 60,
				})
				for i, f := range fillFixtures {
					c.put(f.key, f.resp, t0)
					if i < hotCount {
						c.get(f.key, f.req, t0.Add(time.Second))
					}
				}
				b.StartTimer()
				for _, nf := range newFixtures {
					c.put(nf.key, nf.resp, t1)
				}
				b.StopTimer()
				kept := 0
				for i, f := range fillFixtures {
					if i >= hotCount && i < hotCount+1024 {
						continue
					}
					if _, st := c.get(f.key, f.req, t1); st != entryMiss {
						kept++
					}
				}
				totalKept += int64(kept)
				totalOps++
				b.StartTimer()
			}
			if totalOps > 0 {
				b.ReportMetric(float64(totalKept)/float64(totalOps), "valid-kept")
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(totalOps*inserts), "ns/insert")
			}
		})
	}
}
