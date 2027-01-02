package dnsengine

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func assertLRUInvariants(t *testing.T, c *lruCache) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) != c.lru.Len() {
		t.Fatalf("LRU items=%d != list=%d", len(c.items), c.lru.Len())
	}
	if len(c.items) > c.max {
		t.Fatalf("LRU size=%d > max=%d", len(c.items), c.max)
	}
	if c.bytes > cacheByteLimit || c.bytes < 0 {
		t.Fatalf("LRU bytes=%d out of range", c.bytes)
	}
	var sumBytes, finiteCount int
	for e := c.lru.Front(); e != nil; e = e.Next() {
		entry := e.Value.(*lruEntry)
		if entry.elem != e {
			t.Fatalf("LRU entry elem mismatch for %v", entry.value.key)
		}
		if c.items[entry.value.key] != e {
			t.Fatalf("LRU map mismatch for %v", entry.value.key)
		}
		sumBytes += entry.value.size
		expAt, finite := finalExpiryTime(entry.value.stored, entry.value.ttl, entry.value.negative, c.stale)
		if finite {
			finiteCount++
			if entry.exp.index < 0 || !entry.exp.expiresAt.Equal(expAt) {
				t.Fatalf("LRU expiry node mismatch for %v: idx=%d exp=%v want=%v",
					entry.value.key, entry.exp.index, entry.exp.expiresAt, expAt)
			}
		} else if entry.exp.index != -1 {
			t.Fatalf("LRU infinite-stale entry should not be indexed: idx=%d", entry.exp.index)
		}
	}
	if sumBytes != c.bytes {
		t.Fatalf("LRU bytes=%d != real sum=%d", c.bytes, sumBytes)
	}
	if c.expiry.len() != finiteCount {
		t.Fatalf("LRU expiry heap len=%d != finiteCount=%d", c.expiry.len(), finiteCount)
	}
	assertExpiryHeapInvariants(t, &c.expiry)
}

func TestLRUExpiryFirstPreservesValidAndStopsEarly(t *testing.T) {
	const (
		capacity = 4096
		inserts  = 512
	)
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(65 * time.Second)

	for _, pattern := range []expiredPattern{patternOldest, patternEvery4, patternNewest} {
		t.Run(string(pattern), func(t *testing.T) {
			c := newLRUCache(capacity, staleOptions{})
			c.negativeTTL = 60
			valid, _ := populateCacheScenario(c, capacity, pattern, t0)
			assertLRUInvariants(t, c)

			for i := range inserts {
				f := makeCacheFixture(fmt.Sprintf("lru-new-%d.test.", i), 3600, false)
				if reason := c.put(f.key, f.resp, t1); reason != rejectNone {
					t.Fatalf("put %d failed: %v", i, reason)
				}
			}
			assertLRUInvariants(t, c)

			// Exact requirement: 3072 valid + 512 new + 512 untouched expired = 4096 total (no full sweep).
			if got := c.size(); got != capacity {
				t.Fatalf("size=%d, want %d (must stop evicting expired once capacity met)", got, capacity)
			}
			if kept := countValidSurvivors(c, valid, t1); kept != len(valid) {
				t.Fatalf("valid survivors=%d, want %d", kept, len(valid))
			}
		})
	}
}

func TestLRUOverwriteNetDeltaAndByteLimitMultiEvict(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(65 * time.Second)

	// 1. Overwriting an existing key at full capacity must not evict any other valid item.
	c := newLRUCache(4, staleOptions{})
	c.negativeTTL = 60
	var keys [4]cacheFixture
	for i := range 4 {
		keys[i] = makeCacheFixture(fmt.Sprintf("ov-%d.test.", i), 3600, false)
		c.put(keys[i].key, keys[i].resp, t0)
	}
	// Overwrite keys[0] with updated TTL; no other item should be evicted.
	updated := makeCacheFixture("ov-0.test.", 120, false)
	c.put(updated.key, updated.resp, t1)
	assertLRUInvariants(t, c)
	if kept := countValidSurvivors(c, keys[:], t1); kept != 4 {
		t.Fatalf("overwrite evicted valid entries: kept=%d/4", kept)
	}

	// 2. Byte limit pressure: 1 large write must evict multiple expired small entries before any valid entry.
	cBytes := newLRUCache(4096, staleOptions{})
	cBytes.negativeTTL = 60
	// Fill right up to cacheByteLimit - 2400B with valid ~12 KiB entries.
	var validBig []cacheFixture
	for i := 0; ; i++ {
		f := makeLargeCacheFixture(fmt.Sprintf("vbig-%d.test.", i), 3600, 12000)
		if cBytes.bytes+f.resp.Len() > cacheByteLimit-2400 {
			break
		}
		cBytes.put(f.key, f.resp, t0)
		validBig = append(validBig, f)
	}
	// Fill remaining headroom right up to cacheByteLimit with ~200B expired entries.
	var expSmall []cacheFixture
	for i := 0; ; i++ {
		f := makeLargeCacheFixture(fmt.Sprintf("ebig-%d.test.", i), 10, 200)
		if cBytes.bytes+f.resp.Len() > cacheByteLimit {
			break
		}
		cBytes.put(f.key, f.resp, t0)
		expSmall = append(expSmall, f)
	}
	if len(expSmall) < 5 {
		t.Fatalf("expected at least 5 small expired entries before byte limit, got %d", len(expSmall))
	}
	assertLRUInvariants(t, cBytes)

	// Insert a ~1.5 KiB valid entry at t1: must evict multiple expired ~200B entries and ZERO validBig entries!
	trigger := makeLargeCacheFixture("trigger.test.", 3600, 1500)
	cBytes.put(trigger.key, trigger.resp, t1)
	assertLRUInvariants(t, cBytes)
	if kept := countValidSurvivors(cBytes, validBig, t1); kept != len(validBig) {
		t.Fatalf("byte-limit pressure evicted valid entries before expired ones: kept=%d/%d", kept, len(validBig))
	}
	evictedExpired := (len(validBig) + len(expSmall) + 1) - cBytes.expiry.len()
	if evictedExpired < 2 {
		t.Fatalf("expected multiple expired entries to be evicted under byte pressure, evicted=%d (heap=%d)", evictedExpired, cBytes.expiry.len())
	}

	// Verify retain, restore, and clear preserve invariants.
	snaps := cBytes.snapshot()
	cRestored := newLRUCache(4096, staleOptions{})
	cRestored.restore(snaps, t1)
	assertLRUInvariants(t, cRestored)

	keep := map[cacheKey]struct{}{trigger.key: {}}
	cRestored.retain(keep)
	assertLRUInvariants(t, cRestored)
	if cRestored.size() != 1 {
		t.Fatalf("retain size=%d, want 1", cRestored.size())
	}

	cRestored.clear()
	assertLRUInvariants(t, cRestored)
	if cRestored.size() != 0 || cRestored.bytes != 0 || cRestored.expiry.len() != 0 {
		t.Fatalf("clear did not reset LRU state")
	}
}

func TestLRUPutValidUncacheableEvictsAndKeepsInvariants(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	stale := staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5}
	c := newLRUCache(4, stale)

	f1 := makeCacheFixture("lru-ttl0.test.", 60, false)
	f2 := makeCacheFixture("lru-nodata.test.", 60, false)
	f3 := makeCacheFixture("lru-keep.test.", 60, false)
	for _, f := range []cacheFixture{f1, f2, f3} {
		if reason := c.put(f.key, f.resp, t0); reason != rejectNone {
			t.Fatalf("seed put %s: %v", f.key.question.Name, reason)
		}
	}
	assertLRUInvariants(t, c)

	// Valid TTL=0 evicts stale entry.
	if reason := c.put(f1.key, makeCacheFixture("lru-ttl0.test.", 0, false).resp, t0.Add(2*time.Minute)); reason != rejectUncacheable {
		t.Fatalf("ttl0 put reason = %v, want rejectUncacheable", reason)
	}
	if _, st := c.get(f1.key, f1.req, t0.Add(2*time.Minute)); st != entryMiss {
		t.Fatalf("expected evicted entry to miss, got %v", st)
	}
	assertLRUInvariants(t, c)

	// Valid NODATA without SOA (negativeTTL=0) evicts stale entry.
	nodata := new(dns.Msg).SetReply(f2.req)
	if reason := c.put(f2.key, nodata, t0.Add(2*time.Minute)); reason != rejectNoSOA {
		t.Fatalf("nodata put reason = %v, want rejectNoSOA", reason)
	}
	if _, st := c.get(f2.key, f2.req, t0.Add(2*time.Minute)); st != entryMiss {
		t.Fatalf("expected evicted nodata key to miss, got %v", st)
	}
	assertLRUInvariants(t, c)

	// Truncated / REFUSED / ECS responses preserve existing stale entry.
	truncated := makeCacheFixture("lru-keep.test.", 0, false).resp
	truncated.Truncated = true
	refused := new(dns.Msg).SetRcode(f3.req, dns.RcodeRefused)
	ecsResp := makeCacheFixture("lru-keep.test.", 0, false).resp
	ecsResp.SetEdns0(1232, false)
	ecsResp.IsEdns0().Option = append(ecsResp.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: []byte{192, 0, 2, 0},
	})
	for _, resp := range []*dns.Msg{truncated, refused, ecsResp} {
		if reason := c.put(f3.key, resp, t0.Add(2*time.Minute)); reason != rejectUncacheable {
			t.Fatalf("invalid put reason = %v, want rejectUncacheable", reason)
		}
		if _, st := c.get(f3.key, f3.req, t0.Add(2*time.Minute)); st != entryStale {
			t.Fatalf("invalid response unexpectedly evicted stale entry: state=%v", st)
		}
	}
	if c.size() != 1 {
		t.Fatalf("expected 1 preserved entry, got %d", c.size())
	}
	assertLRUInvariants(t, c)
}
