package dnsengine

import (
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type cacheFixture struct {
	key  cacheKey
	req  *dns.Msg
	resp *dns.Msg
}

func makeCacheFixture(name string, ttl uint32, negative bool) cacheFixture {
	fqdn := dns.Fqdn(name)
	req := new(dns.Msg).SetQuestion(fqdn, dns.TypeA)
	key, ok := makeKey("default", req)
	if !ok {
		panic("unexpected uncacheable test fixture")
	}
	var resp *dns.Msg
	if negative {
		resp = new(dns.Msg).SetRcode(req, dns.RcodeNameError)
	} else {
		resp = new(dns.Msg).SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.IPv4(192, 0, 2, 1),
		}}
	}
	return cacheFixture{key: key, req: req, resp: resp}
}

func makeLargeCacheFixture(name string, ttl uint32, txtBytes int) cacheFixture {
	fqdn := dns.Fqdn(name)
	req := new(dns.Msg).SetQuestion(fqdn, dns.TypeTXT)
	key, ok := makeKey("default", req)
	if !ok {
		panic("unexpected uncacheable large test fixture")
	}
	resp := new(dns.Msg).SetReply(req)
	chunk := make([]byte, 200)
	for i := range chunk {
		chunk[i] = 'a'
	}
	var txts []string
	for rem := txtBytes; rem > 0; {
		n := min(rem, len(chunk))
		txts = append(txts, string(chunk[:n]))
		rem -= n
	}
	resp.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: fqdn, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl},
		Txt: txts,
	}}
	return cacheFixture{key: key, req: req, resp: resp}
}

type expiredPattern string

const (
	patternAllValid expiredPattern = "all-valid"
	patternOldest   expiredPattern = "expired-oldest"
	patternEvery4   expiredPattern = "expired-every4"
	patternNewest   expiredPattern = "expired-newest"
)

func populateCacheScenario(c dnsCache, capacity int, pattern expiredPattern, t0 time.Time) (valid []cacheFixture, expired []cacheFixture) {
	const (
		posTTL = 3600
		negTTL = 60
	)
	expCount := capacity / 4
	for i := range capacity {
		isExp := false
		switch pattern {
		case patternAllValid:
			isExp = false
		case patternOldest:
			isExp = i < expCount
		case patternEvery4:
			isExp = i%4 == 0
		case patternNewest:
			isExp = i >= capacity-expCount
		}
		var f cacheFixture
		if isExp {
			f = makeCacheFixture(fmt.Sprintf("exp-%d.test.", i), negTTL, true)
			expired = append(expired, f)
		} else {
			f = makeCacheFixture(fmt.Sprintf("val-%d.test.", i), posTTL, false)
			valid = append(valid, f)
		}
		if reason := c.put(f.key, f.resp, t0); reason != rejectNone {
			panic(fmt.Sprintf("put failed: %v", reason))
		}
	}
	return valid, expired
}

func countValidSurvivors(c dnsCache, valid []cacheFixture, now time.Time) int {
	kept := 0
	for _, f := range valid {
		if _, state := c.get(f.key, f.req, now); state != entryMiss {
			kept++
		}
	}
	return kept
}

func TestCachePressureScenariosBaseline(t *testing.T) {
	const (
		capacity = 4096
		inserts  = 512
	)
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(65 * time.Second)

	for _, algo := range []string{"lru", "arc"} {
		for _, pattern := range []expiredPattern{patternAllValid, patternOldest, patternEvery4, patternNewest} {
			t.Run(fmt.Sprintf("%s/%s", algo, pattern), func(t *testing.T) {
				c := newCacheWithOptions(cacheOptions{
					algorithm:   algo,
					maxEntries:  capacity,
					negativeTTL: 60,
				})
				valid, _ := populateCacheScenario(c, capacity, pattern, t0)
				for i := range inserts {
					f := makeCacheFixture(fmt.Sprintf("new-%d.test.", i), 3600, false)
					if reason := c.put(f.key, f.resp, t1); reason != rejectNone {
						t.Fatalf("insert %d rejected: %v", i, reason)
					}
				}
				if got := c.size(); got > capacity {
					t.Fatalf("size=%d exceeded capacity=%d", got, capacity)
				}
				kept := countValidSurvivors(c, valid, t1)
				t.Logf("algo=%s pattern=%s valid=%d kept=%d size=%d", algo, pattern, len(valid), kept, c.size())
				if pattern == patternAllValid {
					if kept != capacity-inserts {
						t.Fatalf("all-valid kept=%d, want %d", kept, capacity-inserts)
					}
				} else if kept != len(valid) {
					t.Fatalf("expiry-first failed for %s/%s: kept=%d, want %d", algo, pattern, kept, len(valid))
				}
				switch impl := c.(type) {
				case *lruCache:
					assertLRUInvariants(t, impl)
				case *arcCache:
					assertARCInvariants(t, impl)
				}
			})
		}
	}
}

func TestCacheHotColdAndByteLimit(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(120 * time.Second)

	for _, algo := range []string{"lru", "arc"} {
		t.Run(algo+"/hot-cold-mix", func(t *testing.T) {
			const capacity = 64
			c := newCacheWithOptions(cacheOptions{
				algorithm:   algo,
				maxEntries:  capacity,
				negativeTTL: 60,
			})
			hot := make([]cacheFixture, 0, 16)
			for i := range 16 {
				f := makeCacheFixture(fmt.Sprintf("hot-%d.test.", i), 3600, false)
				c.put(f.key, f.resp, t0)
				// Promote to T2 (ARC) / MRU (LRU).
				if _, st := c.get(f.key, f.req, t0.Add(time.Second)); st != entryFresh {
					t.Fatalf("hot promote failed")
				}
				hot = append(hot, f)
			}
			for i := range capacity - 16 {
				f := makeCacheFixture(fmt.Sprintf("cold-%d.test.", i), 30, true)
				c.put(f.key, f.resp, t0)
			}
			for i := range 16 {
				f := makeCacheFixture(fmt.Sprintf("fresh-%d.test.", i), 3600, false)
				c.put(f.key, f.resp, t1)
			}
			keptHot := countValidSurvivors(c, hot, t1)
			if algo == "arc" && keptHot != len(hot) {
				t.Fatalf("ARC lost hot T2 entries: kept=%d/%d", keptHot, len(hot))
			}
			if c.size() > capacity {
				t.Fatalf("size=%d > capacity=%d", c.size(), capacity)
			}
		})

		t.Run(algo+"/byte-limit", func(t *testing.T) {
			// Each ~12 KiB entry: 1500 entries > 16 MiB cacheByteLimit while < maxEntries=4096.
			c := newCacheWithOptions(cacheOptions{
				algorithm:   algo,
				maxEntries:  4096,
				negativeTTL: 60,
			})
			for i := range 1500 {
				f := makeLargeCacheFixture(fmt.Sprintf("big-%d.test.", i), 3600, 12000)
				if reason := c.put(f.key, f.resp, t0); reason != rejectNone {
					t.Fatalf("large put %d rejected: %v", i, reason)
				}
			}
			switch impl := c.(type) {
			case *lruCache:
				if impl.bytes > cacheByteLimit || impl.bytes <= 0 {
					t.Fatalf("lru bytes=%d out of bounds (limit=%d)", impl.bytes, cacheByteLimit)
				}
			case *arcCache:
				if impl.bytes > cacheByteLimit || impl.bytes <= 0 {
					t.Fatalf("arc bytes=%d out of bounds (limit=%d)", impl.bytes, cacheByteLimit)
				}
				assertARCInvariants(t, impl)
			}
		})
	}
}

func TestCacheExpiryIndexHeapFootprint(t *testing.T) {
	const capacity = 4096
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	fixtures := make([]cacheFixture, capacity)
	for i := range capacity {
		fixtures[i] = makeCacheFixture(fmt.Sprintf("mem-%d.test.", i), 3600, false)
	}
	for _, algo := range []string{"arc", "lru"} {
		t.Run(algo, func(t *testing.T) {
			runtime.GC()
			runtime.GC()
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)

			c := newCacheWithOptions(cacheOptions{algorithm: algo, maxEntries: capacity, negativeTTL: 60})
			for _, f := range fixtures {
				c.put(f.key, f.resp, t0)
			}

			runtime.GC()
			runtime.GC()
			runtime.ReadMemStats(&after)
			var delta int64
			if after.HeapAlloc > before.HeapAlloc {
				delta = int64(after.HeapAlloc - before.HeapAlloc)
			}
			t.Logf("algo=%s entries=%d live_heap_kib=%.1f bytes_per_entry=%.1f",
				algo, c.size(), float64(delta)/1024.0, float64(delta)/float64(capacity))
			runtime.KeepAlive(c)
		})
	}
}
