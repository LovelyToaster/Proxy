package dnsengine

import (
	"bytes"
	"container/list"
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func makeTestMsg(domain string, ttl uint32) *dns.Msg {
	msg := new(dns.Msg).SetQuestion(dns.Fqdn(domain), dns.TypeA)
	rr, _ := dns.NewRR(fmt.Sprintf("%s %d IN A 1.2.3.4", dns.Fqdn(domain), ttl))
	msg.Answer = []dns.RR{rr}
	return msg
}

func TestCacheRetain(t *testing.T) {
	for _, algorithm := range []string{"arc", "lru"} {
		t.Run(algorithm, func(t *testing.T) {
			const capacity = 4
			cache := newCacheWithOptions(cacheOptions{algorithm: algorithm, maxEntries: capacity, negativeTTL: 60,
				stale: staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5}})
			now := time.Now()
			put := func(name string, stored time.Time, negative bool) cacheKey {
				t.Helper()
				q := new(dns.Msg).SetQuestion(name, dns.TypeA)
				key, _ := makeKey("default", q)
				msg := makeTestMsg(name, 60)
				if negative {
					msg = new(dns.Msg).SetRcode(q, dns.RcodeNameError)
				}
				if reason := cache.put(key, msg, stored); reason != rejectNone {
					t.Fatalf("put %s: %v", name, reason)
				}
				return key
			}
			put("ghost.test.", now, false)
			fresh := put("fresh.test.", now.Add(-2*time.Second), false)
			stale := put("stale.test.", now.Add(-2*time.Minute), false)
			negative := put("negative.test.", now.Add(-5*time.Second), true)
			q := new(dns.Msg).SetQuestion(fresh.question.Name, dns.TypeA)
			cache.get(fresh, q, now)
			put("discard.test.", now, false)
			want := map[cacheKey]struct{}{fresh: {}, stale: {}, negative: {}}
			if kept, removed := cache.retain(want); kept != 3 || removed != 1 {
				t.Fatalf("kept %d, removed %d; want 3, 1", kept, removed)
			}
			if keys := cache.keys(); len(keys) != len(want) {
				t.Fatalf("unexpected retained keys: %v", keys)
			}
			if arc, ok := cache.(*arcCache); ok {
				assertARCInvariants(t, arc)
			}
			for _, entry := range []struct {
				key   cacheKey
				state entryState
				ttl   uint32
			}{{fresh, entryFresh, 58}, {stale, entryStale, 5}, {negative, entryFresh, 0}} {
				q := new(dns.Msg).SetQuestion(entry.key.question.Name, dns.TypeA)
				msg, state := cache.get(entry.key, q, now)
				if state != entry.state {
					t.Fatalf("%v: state = %v, want %v", entry.key, state, entry.state)
				}
				if entry.ttl > 0 && msg.Answer[0].Header().Ttl != entry.ttl {
					t.Fatalf("%v: TTL = %v, want %v", entry.key, msg.Answer[0].Header().Ttl, entry.ttl)
				}
			}
			put("refill.test.", now, false)
			if got := cache.size(); got != capacity {
				t.Fatalf("cache did not refill: got %d, want %d", got, capacity)
			}
		})
	}
}

func TestARCBasic(t *testing.T) {
	cache := newARCCache(3, staleOptions{})
	now := time.Now()

	// 1. Put domain1 (into T1)
	req1 := new(dns.Msg).SetQuestion("d1.test.", dns.TypeA)
	key1, _ := makeKey("p", req1)
	cache.put(key1, makeTestMsg("d1.test.", 60), now)
	if cache.size() != 1 {
		t.Fatalf("expected size 1, got %d", cache.size())
	}

	// 2. Query domain1 (moves from T1 to T2)
	got, state := cache.get(key1, req1, now.Add(time.Second))
	if state != entryFresh || got == nil {
		t.Fatalf("expected fresh hit, got state %v", state)
	}

	// 3. Put domain2, domain3
	req2 := new(dns.Msg).SetQuestion("d2.test.", dns.TypeA)
	key2, _ := makeKey("p", req2)
	cache.put(key2, makeTestMsg("d2.test.", 60), now)

	req3 := new(dns.Msg).SetQuestion("d3.test.", dns.TypeA)
	key3, _ := makeKey("p", req3)
	cache.put(key3, makeTestMsg("d3.test.", 60), now)

	if cache.size() != 3 {
		t.Fatalf("expected size 3, got %d", cache.size())
	}

	// 4. Put domain4 (causes eviction). Since d1 is in T2 and d2, d3 are in T1,
	// T1 size > p (initially p=0), so LRU of T1 (d2) should be evicted to B1.
	req4 := new(dns.Msg).SetQuestion("d4.test.", dns.TypeA)
	key4, _ := makeKey("p", req4)
	cache.put(key4, makeTestMsg("d4.test.", 60), now)

	if cache.size() != 3 {
		t.Fatalf("expected size 3 after eviction, got %d", cache.size())
	}

	// d1 (frequent) must still be in cache!
	if msg, state := cache.get(key1, req1, now.Add(2*time.Second)); state != entryFresh || msg == nil {
		t.Fatal("frequent item d1 was unexpectedly evicted")
	}

	// d2 should be evicted (miss)
	if _, state := cache.get(key2, req2, now.Add(2*time.Second)); state != entryMiss {
		t.Fatalf("expected d2 to be evicted, got state %v", state)
	}

	// 5. Query d2 again (it was in B1 ghost list, so this is a ghost hit on put)
	cache.put(key2, makeTestMsg("d2.test.", 60), now)
	// After ghost hit on B1, p should have increased from 0!
	if cache.p <= 0 {
		t.Fatalf("expected p to adaptively increase from 0, got %f", cache.p)
	}

	// 6. Test Clear
	cache.clear()
	if cache.size() != 0 || cache.bytes != 0 || cache.p != 0 {
		t.Fatalf("cache clear failed: size=%d, bytes=%d, p=%f", cache.size(), cache.bytes, cache.p)
	}
}

func TestARCvsLRUScanResistance(t *testing.T) {
	// Compare ARC and LRU under a scan workload:
	// Hot working set of 5 items, cache size 10.
	// Then a scan of 20 one-hit-wonder items.
	// ARC should keep hot items; LRU will completely flush hot items!
	cSize := 10
	arc := newARCCache(cSize, staleOptions{})
	lru := newLRUCache(cSize, staleOptions{})
	now := time.Now()

	// Warm up hot items (accessed twice each so they are marked frequent)
	for i := range 5 {
		name := fmt.Sprintf("hot%d.test.", i)
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("p", req)
		msg := makeTestMsg(name, 300)

		arc.put(key, msg, now)
		arc.get(key, req, now) // 2nd access -> moves to T2 in ARC

		lru.put(key, msg, now)
		lru.get(key, req, now)
	}

	// Perform a scan of 20 sequential items (each accessed once)
	for i := range 20 {
		name := fmt.Sprintf("scan%d.test.", i)
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("p", req)
		msg := makeTestMsg(name, 300)

		arc.put(key, msg, now)
		lru.put(key, msg, now)
	}

	// Check how many hot items survived
	arcHotSurvivors := 0
	lruHotSurvivors := 0

	for i := range 5 {
		name := fmt.Sprintf("hot%d.test.", i)
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("p", req)

		if _, state := arc.get(key, req, now); state == entryFresh {
			arcHotSurvivors++
		}
		if _, state := lru.get(key, req, now); state == entryFresh {
			lruHotSurvivors++
		}
	}

	// In LRU, all 5 hot items are evicted because scan size (20) > cache capacity (10).
	if lruHotSurvivors != 0 {
		t.Fatalf("expected LRU to evict all hot items under scan, but %d survived", lruHotSurvivors)
	}

	// In ARC, hot items in T2 are protected against T1 scan pollution!
	if arcHotSurvivors != 5 {
		t.Fatalf("expected ARC to retain all 5 hot items, but got %d", arcHotSurvivors)
	}
}

func TestStaleWhileRevalidateEvaluation(t *testing.T) {
	stale := staleOptions{
		enabled:  true,
		staleTTL: 3600 * time.Second,
		serveTTL: 5,
	}
	cache := newARCCache(5, stale)
	now := time.Now()

	req := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	key, _ := makeKey("p", req)
	// Entry with 10s TTL
	cache.put(key, makeTestMsg("example.com.", 10), now)

	// 1. Query at +3s -> Fresh
	got, state := cache.get(key, req, now.Add(3*time.Second))
	if state != entryFresh || got == nil {
		t.Fatalf("expected fresh hit, got state %v", state)
	}
	if got.Answer[0].Header().Ttl != 7 {
		t.Fatalf("expected decremented TTL 7, got %d", got.Answer[0].Header().Ttl)
	}

	// 2. Query at +15s -> Stale (TTL expired, but within 3600s stale window)
	got, state = cache.get(key, req, now.Add(15*time.Second))
	if state != entryStale || got == nil {
		t.Fatalf("expected stale hit, got state %v", state)
	}
	if got.Answer[0].Header().Ttl != 5 {
		t.Fatalf("expected rewritten serveTTL 5, got %d", got.Answer[0].Header().Ttl)
	}

	// 3. Query at +4000s -> Expired (Miss)
	got, state = cache.get(key, req, now.Add(4000*time.Second))
	if state != entryMiss || got != nil {
		t.Fatalf("expected miss for expired entry, got state %v", state)
	}
}

func TestARCCapacityOne(t *testing.T) {
	cache := newARCCache(1, staleOptions{})
	now := time.Now()

	req1 := new(dns.Msg).SetQuestion("one.test.", dns.TypeA)
	key1, _ := makeKey("p", req1)
	cache.put(key1, makeTestMsg("one.test.", 60), now)

	if cache.size() != 1 {
		t.Fatalf("expected size 1, got %d", cache.size())
	}

	req2 := new(dns.Msg).SetQuestion("two.test.", dns.TypeA)
	key2, _ := makeKey("p", req2)
	cache.put(key2, makeTestMsg("two.test.", 60), now)

	if cache.size() != 1 {
		t.Fatalf("expected size 1, got %d", cache.size())
	}
	if _, state := cache.get(key1, req1, now); state != entryMiss {
		t.Fatal("expected key1 to be evicted")
	}
	if _, state := cache.get(key2, req2, now); state != entryFresh {
		t.Fatal("expected key2 to be fresh")
	}
}

func TestLRUStaleEvaluation(t *testing.T) {
	stale := staleOptions{
		enabled:  true,
		staleTTL: 60 * time.Second,
		serveTTL: 3,
	}
	cache := newLRUCache(2, stale)
	now := time.Now()

	req := new(dns.Msg).SetQuestion("lru.test.", dns.TypeA)
	key, _ := makeKey("p", req)
	cache.put(key, makeTestMsg("lru.test.", 10), now)

	// Fresh
	got, state := cache.get(key, req, now.Add(2*time.Second))
	if state != entryFresh || got.Answer[0].Header().Ttl != 8 {
		t.Fatalf("unexpected fresh: state=%v, got=%v", state, got)
	}

	// Stale
	got, state = cache.get(key, req, now.Add(20*time.Second))
	if state != entryStale || got.Answer[0].Header().Ttl != 3 {
		t.Fatalf("unexpected stale: state=%v, got=%v", state, got)
	}

	// Expired
	got, state = cache.get(key, req, now.Add(100*time.Second))
	if state != entryMiss || got != nil {
		t.Fatalf("unexpected miss: state=%v, got=%v", state, got)
	}
}

func TestNegativeCacheNeverServesStale(t *testing.T) {
	stale := staleOptions{
		enabled:  true,
		staleTTL: 24 * time.Hour,
		serveTTL: 5,
	}
	now := time.Now()

	for _, tc := range []struct {
		name  string
		cache dnsCache
	}{
		{"arc", newCacheWithOptions(cacheOptions{algorithm: "arc", maxEntries: 8, negativeTTL: 10, stale: stale})},
		{"lru", newCacheWithOptions(cacheOptions{algorithm: "lru", maxEntries: 8, negativeTTL: 10, stale: stale})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 1. NXDOMAIN
			nxReq := new(dns.Msg).SetQuestion("missing.test.", dns.TypeA)
			nxKey, _ := makeKey("p", nxReq)
			nxResp := new(dns.Msg).SetRcode(nxReq, dns.RcodeNameError)
			if reason := tc.cache.put(nxKey, nxResp, now); reason != rejectNone {
				t.Fatalf("expected NXDOMAIN to cache, got %v", reason)
			}
			if got, state := tc.cache.get(nxKey, nxReq, now.Add(5*time.Second)); state != entryFresh || got == nil {
				t.Fatalf("expected fresh NXDOMAIN hit, got state=%v", state)
			}
			if got, state := tc.cache.get(nxKey, nxReq, now.Add(10*time.Second)); state != entryMiss || got != nil {
				t.Fatalf("expected expired NXDOMAIN to miss (no stale), got state=%v msg=%v", state, got)
			}

			// 2. NODATA
			ndReq := new(dns.Msg).SetQuestion("nodata.test.", dns.TypeAAAA)
			ndKey, _ := makeKey("p", ndReq)
			ndResp := new(dns.Msg).SetReply(ndReq)
			if reason := tc.cache.put(ndKey, ndResp, now); reason != rejectNone {
				t.Fatalf("expected NODATA to cache, got %v", reason)
			}
			if got, state := tc.cache.get(ndKey, ndReq, now.Add(5*time.Second)); state != entryFresh || got == nil {
				t.Fatalf("expected fresh NODATA hit, got state=%v", state)
			}
			if got, state := tc.cache.get(ndKey, ndReq, now.Add(10*time.Second)); state != entryMiss || got != nil {
				t.Fatalf("expected expired NODATA to miss (no stale), got state=%v msg=%v", state, got)
			}
		})
	}
}

func assertARCInvariants(t *testing.T, c *arcCache) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	t1, t2, b1, b2 := c.t1.Len(), c.t2.Len(), c.b1.Len(), c.b2.Len()
	if t1+t2 > c.c {
		t.Fatalf("ARC invariant violated: t1(%d)+t2(%d) > c(%d)", t1, t2, c.c)
	}
	if b1+b2 > c.c {
		t.Fatalf("ARC invariant violated: b1(%d)+b2(%d) > c(%d)", b1, b2, c.c)
	}
	if t1+b1 > c.c {
		t.Fatalf("ARC invariant violated: t1(%d)+b1(%d) > c(%d)", t1, b1, c.c)
	}
	if t1+t2+b1+b2 > 2*c.c {
		t.Fatalf("ARC invariant violated: total(%d) > 2*c(%d)", t1+t2+b1+b2, 2*c.c)
	}
	if len(c.items) != t1+t2+b1+b2 {
		t.Fatalf("ARC invariant violated: len(items)=%d != lists=%d", len(c.items), t1+t2+b1+b2)
	}
	if c.bytes < 0 || c.bytes > cacheByteLimit {
		t.Fatalf("ARC invariant violated: bytes=%d out of range", c.bytes)
	}
	var sumBytes, finiteCount int
	checkLive := func(l *list.List, wantLoc arcLocation) {
		for e := l.Front(); e != nil; e = e.Next() {
			entry := e.Value.(*arcEntry)
			if entry.loc != wantLoc || entry.elem != e || c.items[entry.key] != e || entry.value == nil {
				t.Fatalf("ARC live entry corrupted for %v: loc=%v want=%v elemOK=%v val=%v",
					entry.key, entry.loc, wantLoc, entry.elem == e, entry.value != nil)
			}
			sumBytes += entry.value.size
			expAt, finite := finalExpiryTime(entry.value.stored, entry.value.ttl, entry.value.negative, c.stale)
			if finite {
				finiteCount++
				if entry.exp.index < 0 || !entry.exp.expiresAt.Equal(expAt) || entry.exp.owner != entry {
					t.Fatalf("ARC expiry node mismatch for %v: idx=%d exp=%v want=%v",
						entry.key, entry.exp.index, entry.exp.expiresAt, expAt)
				}
			} else if entry.exp.index != -1 {
				t.Fatalf("ARC infinite-stale entry should not be indexed: idx=%d", entry.exp.index)
			}
		}
	}
	checkGhost := func(l *list.List, wantLoc arcLocation) {
		for e := l.Front(); e != nil; e = e.Next() {
			entry := e.Value.(*arcEntry)
			if entry.loc != wantLoc || entry.elem != e || c.items[entry.key] != e || entry.value != nil {
				t.Fatalf("ARC ghost entry corrupted for %v: loc=%v want=%v elemOK=%v val=%v",
					entry.key, entry.loc, wantLoc, entry.elem == e, entry.value != nil)
			}
			if entry.exp.index != -1 || entry.exp.owner != nil {
				t.Fatalf("ARC ghost entry still indexed in expiry heap: idx=%d", entry.exp.index)
			}
		}
	}
	checkLive(&c.t1, locT1)
	checkLive(&c.t2, locT2)
	checkGhost(&c.b1, locB1)
	checkGhost(&c.b2, locB2)
	if sumBytes != c.bytes {
		t.Fatalf("ARC bytes=%d != real sum=%d", c.bytes, sumBytes)
	}
	if c.expiry.len() != finiteCount {
		t.Fatalf("ARC expiry heap len=%d != finiteCount=%d", c.expiry.len(), finiteCount)
	}
	assertExpiryHeapInvariants(t, &c.expiry)
}

func TestARCRecoversCapacityAfterExpiration(t *testing.T) {
	const capSize = 32
	stale := staleOptions{
		enabled:  true,
		staleTTL: 24 * time.Hour,
		serveTTL: 5,
	}
	c := newARCCache(capSize, stale)
	c.negativeTTL = 60
	now := time.Now()

	// 1. Churn 96 entries (mix of positive and negative, with some promoted to T2)
	// so both T1/T2 and B1/B2 reach full capacity.
	for i := range 96 {
		name := fmt.Sprintf("init-%d.test.", i)
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("p", req)
		if i%2 == 0 {
			c.put(key, makeTestMsg(name, 60), now)
		} else {
			neg := new(dns.Msg).SetRcode(req, dns.RcodeNameError)
			c.put(key, neg, now)
		}
		if i%3 == 0 {
			c.get(key, req, now)
		}
		assertARCInvariants(t, c)
	}
	if c.size() != capSize {
		t.Fatalf("expected full cache size %d, got %d", capSize, c.size())
	}

	// 2. Advance time past TTL + staleTTL so all live entries expire,
	// then probe most live entries so get() deletes them down to 3 entries.
	expiredAt := now.Add(25 * time.Hour)
	var liveKeys []cacheKey
	c.mu.Lock()
	for e := c.t1.Front(); e != nil; e = e.Next() {
		liveKeys = append(liveKeys, e.Value.(*arcEntry).key)
	}
	for e := c.t2.Front(); e != nil; e = e.Next() {
		liveKeys = append(liveKeys, e.Value.(*arcEntry).key)
	}
	c.mu.Unlock()

	for i := range len(liveKeys) - 3 {
		k := liveKeys[i]
		req := new(dns.Msg).SetQuestion(k.question.Name, k.question.Qtype)
		if _, state := c.get(k, req, expiredAt); state != entryMiss {
			t.Fatalf("expected expired entry %s to miss, got %v", k.question.Name, state)
		}
		assertARCInvariants(t, c)
	}
	if c.size() != 3 {
		t.Fatalf("expected shrunk cache size 3, got %d", c.size())
	}

	// 3. Collect ghost keys from B1 and B2 and verify ghost-hit puts (Case 2 & Case 3)
	// grow live cache size rather than evicting existing live entries.
	var ghostKeys []cacheKey
	c.mu.Lock()
	for e := c.b1.Front(); e != nil; e = e.Next() {
		ghostKeys = append(ghostKeys, e.Value.(*arcEntry).key)
	}
	for e := c.b2.Front(); e != nil; e = e.Next() {
		ghostKeys = append(ghostKeys, e.Value.(*arcEntry).key)
	}
	c.mu.Unlock()
	if len(ghostKeys) == 0 {
		t.Fatal("expected non-empty ghost lists")
	}

	repopulateAt := expiredAt.Add(time.Second)
	for i := 0; i < len(ghostKeys) && c.size() < capSize; i++ {
		k := ghostKeys[i]
		prevSize := c.size()
		c.put(k, makeTestMsg(k.question.Name, 300), repopulateAt)
		assertARCInvariants(t, c)
		if c.size() != prevSize+1 {
			t.Fatalf("expected ghost-hit put to grow cache from %d to %d, got %d", prevSize, prevSize+1, c.size())
		}
	}

	// 4. Insert fresh keys (Case 4) until cache reaches full capacity again.
	for i := 0; i < capSize; i++ {
		name := fmt.Sprintf("recover-%d.test.", i)
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("p", req)
		c.put(key, makeTestMsg(name, 300), repopulateAt)
		assertARCInvariants(t, c)
	}
	if c.size() != capSize {
		t.Fatalf("expected cache size to recover to %d, got %d", capSize, c.size())
	}
}

func TestARCReplaceWhenT2EmptyAndPHigh(t *testing.T) {
	c := newARCCache(4, staleOptions{})
	now := time.Now()
	c.p = float64(c.c)

	for i := range 2 {
		name := fmt.Sprintf("t1-%d.test.", i)
		req := new(dns.Msg).SetQuestion(name, dns.TypeA)
		key, _ := makeKey("p", req)
		c.put(key, makeTestMsg(name, 300), now)
	}
	if c.t1.Len() != 2 || c.t2.Len() != 0 {
		t.Fatalf("expected t1=2, t2=0, got t1=%d, t2=%d", c.t1.Len(), c.t2.Len())
	}

	c.mu.Lock()
	c.replace(false, c.p)
	c.mu.Unlock()

	if c.t1.Len() != 1 || c.b1.Len() != 1 {
		t.Fatalf("expected replace to evict 1 entry from t1 to b1, got t1=%d, b1=%d", c.t1.Len(), c.b1.Len())
	}
	assertARCInvariants(t, c)

	// Also verify enforceByteLimit terminates and evicts from T1 when T2 is empty and p == c.
	c.mu.Lock()
	remaining := c.t1.Front().Value.(*arcEntry)
	c.bytes -= remaining.value.size
	remaining.value.size = cacheByteLimit + 1024
	c.bytes += remaining.value.size
	c.enforceByteLimit()
	c.mu.Unlock()
	if c.bytes > cacheByteLimit || c.t1.Len() != 0 {
		t.Fatalf("expected enforceByteLimit to clear oversized bytes from T1, got bytes=%d t1=%d", c.bytes, c.t1.Len())
	}
}

func TestCacheAgeClockSkew(t *testing.T) {
	stored := time.Now().Truncate(time.Second)
	past := stored.Add(-10 * time.Minute)

	req := new(dns.Msg).SetQuestion("skew.test.", dns.TypeA)
	key, _ := makeKey("p", req)
	resp := makeTestMsg("skew.test.", 60)

	// 1. evaluate() with clock before stored must stay fresh
	c := newARCCache(4, staleOptions{})
	c.put(key, resp, stored)
	got, state := c.get(key, req, past)
	if state != entryFresh || got == nil {
		t.Fatalf("expected fresh hit under backward clock skew, got state=%v", state)
	}

	// 2. loadPersist() and restore() with clock before stored must keep entry
	snaps := c.snapshot()
	var buf bytes.Buffer
	if err := savePersist(&buf, snaps); err != nil {
		t.Fatalf("savePersist failed: %v", err)
	}
	loaded, err := loadPersist(bytes.NewReader(buf.Bytes()), past, staleOptions{})
	if err != nil || len(loaded) != 1 {
		t.Fatalf("expected 1 persisted entry under backward clock skew, got len=%d err=%v", len(loaded), err)
	}

	arcRestored := newARCCache(4, staleOptions{})
	arcRestored.restore(loaded, past)
	if arcRestored.size() != 1 {
		t.Fatalf("expected ARC restore to keep entry under backward clock skew, got %d", arcRestored.size())
	}

	lruRestored := newLRUCache(4, staleOptions{})
	lruRestored.restore(loaded, past)
	if lruRestored.size() != 1 {
		t.Fatalf("expected LRU restore to keep entry under backward clock skew, got %d", lruRestored.size())
	}
}

func TestARCExpiryDoesNotTouchGhostsOrP(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(65 * time.Second)

	c := newARCCache(8, staleOptions{})
	c.negativeTTL = 60

	// Put 4 valid items promoted to T2, 2 expired items promoted to T2, 2 expired items in T1.
	var valid []cacheFixture
	for i := range 4 {
		f := makeCacheFixture(fmt.Sprintf("v-t2-%d.test.", i), 3600, false)
		c.put(f.key, f.resp, t0)
		c.get(f.key, f.req, t0.Add(time.Second))
		valid = append(valid, f)
	}
	for i := range 2 {
		f := makeCacheFixture(fmt.Sprintf("e-t2-%d.test.", i), 60, true)
		c.put(f.key, f.resp, t0)
		c.get(f.key, f.req, t0.Add(time.Second))
	}
	for i := range 2 {
		f := makeCacheFixture(fmt.Sprintf("e-t1-%d.test.", i), 60, true)
		c.put(f.key, f.resp, t0)
	}
	assertARCInvariants(t, c)
	pBefore := c.p

	// Insert 4 new keys at t1: all 4 expired entries (2 from T1, 2 from T2) should be evicted
	// WITHOUT entering B1/B2 and WITHOUT changing p!
	for i := range 4 {
		f := makeCacheFixture(fmt.Sprintf("fresh-%d.test.", i), 3600, false)
		c.put(f.key, f.resp, t1)
		assertARCInvariants(t, c)
	}
	if c.b1.Len() != 0 || c.b2.Len() != 0 {
		t.Fatalf("natural expiry must not populate ghosts: b1=%d b2=%d", c.b1.Len(), c.b2.Len())
	}
	if c.p != pBefore {
		t.Fatalf("natural expiry must not change p: got=%f want=%f", c.p, pBefore)
	}
	if kept := countValidSurvivors(c, valid, t1); kept != len(valid) {
		t.Fatalf("valid T2 entries lost: kept=%d/%d", kept, len(valid))
	}

	// Next insert has all valid items: must fall back to original ARC eviction (creating a ghost).
	overflow := makeCacheFixture("overflow.test.", 3600, false)
	c.put(overflow.key, overflow.resp, t1)
	assertARCInvariants(t, c)
	if c.b1.Len()+c.b2.Len() != 1 {
		t.Fatalf("all-valid eviction should create 1 ghost, got b1=%d b2=%d", c.b1.Len(), c.b2.Len())
	}

	// Repeated clear and same-key refresh must keep invariants intact.
	c.put(valid[0].key, makeTestMsg("v-t2-0.test.", 7200), t1.Add(time.Second))
	assertARCInvariants(t, c)
	c.clear()
	assertARCInvariants(t, c)
	c.clear()
	assertARCInvariants(t, c)
}

func TestARCGhostHitStillAdaptsPAndPrefersExpired(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t1 := t0.Add(65 * time.Second)

	c := newARCCache(4, staleOptions{})
	c.negativeTTL = 60

	// Fill 4 valid items and evict item 0 to B1 via item 4 (an expiring negative item).
	k0 := makeCacheFixture("g0.test.", 3600, false)
	k1 := makeCacheFixture("g1.test.", 3600, false)
	k2 := makeCacheFixture("g2.test.", 3600, false)
	k3 := makeCacheFixture("g3.test.", 3600, false)
	for _, f := range []cacheFixture{k0, k1, k2, k3} {
		c.put(f.key, f.resp, t0)
	}
	// Promote k3 to T2 so |T1|<c and the next miss triggers replace() moving k0 -> B1.
	c.get(k3.key, k3.req, t0)
	exp := makeCacheFixture("g-exp.test.", 60, true)
	c.put(exp.key, exp.resp, t0) // evicts k0 -> B1
	assertARCInvariants(t, c)
	if c.b1.Len() != 1 {
		t.Fatalf("expected k0 in B1, b1=%d", c.b1.Len())
	}

	// Now at t1 (exp is expired), re-insert k0 (B1 ghost hit):
	// p must increase, AND exp must be evicted instead of valid k1/k2/k3!
	c.put(k0.key, k0.resp, t1)
	assertARCInvariants(t, c)
	if c.p <= 0 {
		t.Fatalf("B1 ghost hit did not adapt p: p=%f", c.p)
	}
	for _, f := range []cacheFixture{k0, k1, k2, k3} {
		if _, st := c.get(f.key, f.req, t1); st != entryFresh {
			t.Fatalf("valid item %s was evicted on ghost hit despite expired entry present", f.key.question.Name)
		}
	}
}

func TestARCPutValidUncacheableEvictsAndKeepsInvariants(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	stale := staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5}
	c := newARCCache(4, stale)

	// 1. Seed entries in T1 and T2; promote t2Item to T2.
	t1Item := makeCacheFixture("arc-t1.test.", 60, false)
	t2Item := makeCacheFixture("arc-t2.test.", 60, false)
	keepItem := makeCacheFixture("arc-keep.test.", 60, false)
	for _, f := range []cacheFixture{t1Item, t2Item, keepItem} {
		if reason := c.put(f.key, f.resp, t0); reason != rejectNone {
			t.Fatalf("seed put %s: %v", f.key.question.Name, reason)
		}
	}
	if _, st := c.get(t2Item.key, t2Item.req, t0.Add(time.Second)); st != entryFresh {
		t.Fatalf("promote t2Item failed: %v", st)
	}
	assertARCInvariants(t, c)
	pBefore := c.p

	// 2. TTL=0 valid response evicts T1 entry without polluting ghosts or changing p.
	ttl0 := makeCacheFixture("arc-t1.test.", 0, false)
	if reason := c.put(t1Item.key, ttl0.resp, t0.Add(2*time.Minute)); reason != rejectUncacheable {
		t.Fatalf("ttl0 put reason = %v, want rejectUncacheable", reason)
	}
	if _, st := c.get(t1Item.key, t1Item.req, t0.Add(2*time.Minute)); st != entryMiss {
		t.Fatalf("expected evicted T1 entry to miss, got %v", st)
	}
	if c.p != pBefore || c.b1.Len() != 0 || c.b2.Len() != 0 {
		t.Fatalf("eviction should not touch ghosts or p: p=%f b1=%d b2=%d", c.p, c.b1.Len(), c.b2.Len())
	}
	assertARCInvariants(t, c)

	// 3. NODATA without SOA when negativeTTL=0 evicts T2 entry.
	nodata := new(dns.Msg).SetReply(t2Item.req)
	if reason := c.put(t2Item.key, nodata, t0.Add(2*time.Minute)); reason != rejectNoSOA {
		t.Fatalf("nodata put reason = %v, want rejectNoSOA", reason)
	}
	if _, st := c.get(t2Item.key, t2Item.req, t0.Add(2*time.Minute)); st != entryMiss {
		t.Fatalf("expected evicted T2 entry to miss, got %v", st)
	}
	assertARCInvariants(t, c)

	// 4. Oversized valid response (>16 KiB) evicts existing entry.
	oversized := makeLargeCacheFixture("arc-keep.test.", 60, 17000)
	if reason := c.put(keepItem.key, oversized.resp, t0.Add(2*time.Minute)); reason != rejectUncacheable {
		t.Fatalf("oversized put reason = %v, want rejectUncacheable", reason)
	}
	if _, st := c.get(keepItem.key, keepItem.req, t0.Add(2*time.Minute)); st != entryMiss {
		t.Fatalf("expected evicted oversized key to miss, got %v", st)
	}
	if c.size() != 0 || c.bytes != 0 {
		t.Fatalf("expected empty cache after evictions, size=%d bytes=%d", c.size(), c.bytes)
	}
	assertARCInvariants(t, c)

	// 5. Invalid/error/client-specific responses must NOT evict existing entry.
	if reason := c.put(keepItem.key, keepItem.resp, t0); reason != rejectNone {
		t.Fatalf("re-seed keepItem: %v", reason)
	}
	truncated := makeCacheFixture("arc-keep.test.", 0, false).resp
	truncated.Truncated = true
	refused := new(dns.Msg).SetRcode(keepItem.req, dns.RcodeRefused)
	ecsResp := makeCacheFixture("arc-keep.test.", 0, false).resp
	ecsResp.SetEdns0(1232, false)
	ecsResp.IsEdns0().Option = append(ecsResp.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: []byte{192, 0, 2, 0},
	})
	for _, resp := range []*dns.Msg{truncated, refused, ecsResp} {
		if reason := c.put(keepItem.key, resp, t0.Add(2*time.Minute)); reason != rejectUncacheable {
			t.Fatalf("invalid put reason = %v, want rejectUncacheable", reason)
		}
		if _, st := c.get(keepItem.key, keepItem.req, t0.Add(2*time.Minute)); st != entryStale {
			t.Fatalf("invalid response unexpectedly evicted stale entry: state=%v", st)
		}
	}
	assertARCInvariants(t, c)
}
