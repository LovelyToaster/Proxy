package dnsengine

import (
	"container/list"
	"math"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type arcLocation int

const (
	locT1 arcLocation = iota + 1
	locT2
	locB1
	locB2
)

type arcEntry struct {
	key   cacheKey
	loc   arcLocation
	value *cacheValue // non-nil for T1/T2, nil for B1/B2
	elem  *list.Element
	exp   expiryNode[*arcEntry]
}

type arcCache struct {
	mu          sync.Mutex
	c           int     // maximum capacity
	p           float64 // adaptive target size of T1
	bytes       int     // total cached bytes in memory (T1 + T2)
	negativeTTL uint32
	stale       staleOptions

	t1 list.List
	t2 list.List
	b1 list.List
	b2 list.List

	items  map[cacheKey]*list.Element
	expiry expiryHeap[*arcEntry]
}

func newARCCache(capacity int, stale staleOptions) *arcCache {
	return &arcCache{
		c:     capacity,
		stale: stale,
		items: make(map[cacheKey]*list.Element),
	}
}

func (c *arcCache) capacity() int {
	return c.c
}

func (c *arcCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t1.Len() + c.t2.Len()
}

func (c *arcCache) keys() []cacheKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]cacheKey, 0, len(c.items))
	for key := range c.items {
		keys = append(keys, key)
	}
	return keys
}

func (c *arcCache) retain(keys map[cacheKey]struct{}) (kept, removed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	before := c.t1.Len() + c.t2.Len()
	for key, elem := range c.items {
		if _, keep := keys[key]; keep {
			continue
		}
		loc := elem.Value.(*arcEntry).loc
		if loc == locB1 || loc == locB2 {
			c.removeGhost(elem)
		} else {
			c.removeCachedElement(elem)
		}
	}
	kept = c.t1.Len() + c.t2.Len()
	return kept, before - kept
}

func (c *arcCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expiry.clear()
	for _, elem := range c.items {
		entry := elem.Value.(*arcEntry)
		entry.value = nil
		entry.elem = nil
	}
	clear(c.items)
	c.t1.Init()
	c.t2.Init()
	c.b1.Init()
	c.b2.Init()
	c.bytes = 0
	c.p = 0
}

func (c *arcCache) pushFront(loc arcLocation, entry *arcEntry) {
	entry.loc = loc
	switch loc {
	case locT1:
		entry.elem = c.t1.PushFront(entry)
	case locT2:
		entry.elem = c.t2.PushFront(entry)
	case locB1:
		entry.elem = c.b1.PushFront(entry)
	case locB2:
		entry.elem = c.b2.PushFront(entry)
	}
	c.items[entry.key] = entry.elem
}

func (c *arcCache) upsertExpiry(entry *arcEntry) {
	if entry.value == nil {
		c.expiry.remove(&entry.exp)
		return
	}
	expAt, finite := finalExpiryTime(entry.value.stored, entry.value.ttl, entry.value.negative, c.stale)
	c.expiry.upsert(&entry.exp, entry, expAt, finite)
}

func (c *arcCache) evictExpiredFor(netEntries, netBytes int, now time.Time) {
	for c.t1.Len()+c.t2.Len()+netEntries > c.c || c.bytes+netBytes > cacheByteLimit {
		expired, ok := c.expiry.peekExpired(now)
		if !ok {
			return
		}
		// Natural expiration removes from T1/T2 without entering B1/B2 or adjusting p.
		c.removeCachedElement(expired.elem)
	}
}

func (c *arcCache) get(key cacheKey, query *dns.Msg, now time.Time) (*dns.Msg, entryState) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.items[key]
	if !ok {
		return nil, entryMiss
	}
	entry := elem.Value.(*arcEntry)
	if entry.loc == locB1 || entry.loc == locB2 {
		return nil, entryMiss
	}

	val := entry.value
	msg, state := val.evaluate(query, now, c.stale)
	if state == entryMiss {
		c.removeCachedElement(elem)
		return nil, entryMiss
	}

	// Hits on T1 or T2 move the entry to MRU of T2.
	if entry.loc == locT1 {
		c.t1.Remove(elem)
		c.pushFront(locT2, entry)
	} else if entry.loc == locT2 {
		c.t2.MoveToFront(elem)
	}

	return msg, state
}

func (c *arcCache) delete(key cacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, exists := c.items[key]
	if !exists {
		return
	}
	loc := elem.Value.(*arcEntry).loc
	if loc == locB1 || loc == locB2 {
		c.removeGhost(elem)
	} else {
		c.removeCachedElement(elem)
	}
}

func (c *arcCache) put(key cacheKey, response *dns.Msg, now time.Time) putRejectReason {
	if c.c <= 0 {
		return rejectUncacheable
	}
	val, reason := prepareCacheValue(key, response, now, c.negativeTTL)
	if reason != rejectNone {
		if isValidResponseForCache(response) {
			c.delete(key)
		}
		return reason
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	elem, exists := c.items[key]
	if exists {
		entry := elem.Value.(*arcEntry)
		switch entry.loc {
		case locT1, locT2:
			// Case 1: entry already in memory cache.
			oldSize := 0
			if entry.value != nil {
				oldSize = entry.value.size
			}
			// Remove self from expiry heap before evicting other expired entries under byte pressure.
			c.expiry.remove(&entry.exp)
			c.evictExpiredFor(0, val.size-oldSize, now)
			c.bytes += val.size - oldSize
			if entry.value != nil {
				*entry.value = val
			} else {
				v := val
				entry.value = &v
			}
			if entry.loc == locT1 {
				c.t1.Remove(elem)
				c.pushFront(locT2, entry)
			} else {
				c.t2.MoveToFront(elem)
			}
			c.upsertExpiry(entry)
			c.enforceByteLimit()
			return rejectNone

		case locB1:
			// Case 2: Ghost hit in B1.
			b1Len := c.b1.Len()
			b2Len := c.b2.Len()
			delta := 1.0
			if b1Len < b2Len && b1Len > 0 {
				delta = float64(b2Len) / float64(b1Len)
			}
			c.p = math.Min(float64(c.c), c.p+delta)
			c.evictExpiredFor(1, val.size, now)
			if c.t1.Len()+c.t2.Len() >= c.c {
				c.replace(false, c.p)
			}

			c.b1.Remove(elem)
			v := val
			entry.value = &v
			c.pushFront(locT2, entry)
			c.bytes += val.size
			c.upsertExpiry(entry)
			c.enforceByteLimit()
			return rejectNone

		case locB2:
			// Case 3: Ghost hit in B2.
			b1Len := c.b1.Len()
			b2Len := c.b2.Len()
			delta := 1.0
			if b2Len < b1Len && b2Len > 0 {
				delta = float64(b1Len) / float64(b2Len)
			}
			c.p = math.Max(0.0, c.p-delta)
			c.evictExpiredFor(1, val.size, now)
			if c.t1.Len()+c.t2.Len() >= c.c {
				c.replace(true, c.p)
			}

			c.b2.Remove(elem)
			v := val
			entry.value = &v
			c.pushFront(locT2, entry)
			c.bytes += val.size
			c.upsertExpiry(entry)
			c.enforceByteLimit()
			return rejectNone
		}
	}

	// Case 4: Complete miss.
	c.evictExpiredFor(1, val.size, now)
	l1Len := c.t1.Len() + c.b1.Len()
	if l1Len >= c.c {
		if c.t1.Len() < c.c {
			for c.t1.Len()+c.b1.Len() >= c.c && c.b1.Len() > 0 {
				c.removeGhost(c.b1.Back())
			}
			if c.t1.Len()+c.t2.Len() >= c.c {
				c.replace(false, c.p)
			}
		} else {
			c.removeCachedElement(c.t1.Back())
		}
	} else {
		total := c.t1.Len() + c.t2.Len() + c.b1.Len() + c.b2.Len()
		if total >= 2*c.c {
			if c.b2.Len() > 0 {
				c.removeGhost(c.b2.Back())
			} else if c.b1.Len() > 0 {
				c.removeGhost(c.b1.Back())
			}
		}
		if c.t1.Len()+c.t2.Len() >= c.c {
			c.replace(false, c.p)
		}
	}

	v := val
	entry := &arcEntry{
		key:   key,
		value: &v,
	}
	entry.exp.index = -1
	c.pushFront(locT1, entry)
	c.bytes += val.size
	c.upsertExpiry(entry)
	c.enforceByteLimit()
	return rejectNone
}

func (c *arcCache) replace(inB2 bool, p float64) {
	t1Len := c.t1.Len()
	if t1Len > 0 && (c.t2.Len() == 0 || float64(t1Len) > p || (inB2 && float64(t1Len) == p)) {
		// Evict LRU of T1 to MRU of B1.
		back := c.t1.Back()
		entry := back.Value.(*arcEntry)
		c.t1.Remove(back)
		c.expiry.remove(&entry.exp)
		if entry.value != nil {
			c.bytes -= entry.value.size
		}
		entry.value = nil
		c.pushFront(locB1, entry)
	} else if c.t2.Len() > 0 {
		// Evict LRU of T2 to MRU of B2.
		back := c.t2.Back()
		entry := back.Value.(*arcEntry)
		c.t2.Remove(back)
		c.expiry.remove(&entry.exp)
		if entry.value != nil {
			c.bytes -= entry.value.size
		}
		entry.value = nil
		c.pushFront(locB2, entry)
	}
}

func (c *arcCache) removeCachedElement(elem *list.Element) {
	if elem == nil {
		return
	}
	entry := elem.Value.(*arcEntry)
	delete(c.items, entry.key)
	c.expiry.remove(&entry.exp)
	if entry.value != nil {
		c.bytes -= entry.value.size
		entry.value = nil
	}
	if entry.loc == locT1 {
		c.t1.Remove(elem)
	} else if entry.loc == locT2 {
		c.t2.Remove(elem)
	}
	entry.elem = nil
}

func (c *arcCache) removeGhost(elem *list.Element) {
	if elem == nil {
		return
	}
	entry := elem.Value.(*arcEntry)
	delete(c.items, entry.key)
	if entry.loc == locB1 {
		c.b1.Remove(elem)
	} else if entry.loc == locB2 {
		c.b2.Remove(elem)
	}
	entry.elem = nil
}

func (c *arcCache) enforceByteLimit() {
	for c.bytes > cacheByteLimit && (c.t1.Len() > 0 || c.t2.Len() > 0) {
		c.replace(false, c.p)
	}
	for c.b1.Len()+c.b2.Len() > c.c {
		if c.b1.Len() > int(c.p) && c.b1.Len() > 0 {
			c.removeGhost(c.b1.Back())
		} else if c.b2.Len() > 0 {
			c.removeGhost(c.b2.Back())
		} else if c.b1.Len() > 0 {
			c.removeGhost(c.b1.Back())
		} else {
			break
		}
	}
}

func (c *arcCache) snapshot() []cacheSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	res := make([]cacheSnapshot, 0, c.t1.Len()+c.t2.Len())
	for e := c.t2.Front(); e != nil; e = e.Next() {
		entry := e.Value.(*arcEntry)
		if entry.value != nil && entry.value.response != nil && !entry.value.negative {
			res = append(res, cacheSnapshot{
				Key:      entry.key,
				Response: entry.value.response.Copy(),
				Stored:   entry.value.stored,
				TTL:      entry.value.ttl,
				Frequent: true,
			})
		}
	}
	for e := c.t1.Front(); e != nil; e = e.Next() {
		entry := e.Value.(*arcEntry)
		if entry.value != nil && entry.value.response != nil && !entry.value.negative {
			res = append(res, cacheSnapshot{
				Key:      entry.key,
				Response: entry.value.response.Copy(),
				Stored:   entry.value.stored,
				TTL:      entry.value.ttl,
				Frequent: false,
			})
		}
	}
	return res
}

func (c *arcCache) restore(items []cacheSnapshot, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, item := range items {
		if item.Response == nil || isNegativeResponse(item.Response, item.Key.question.Qtype) {
			continue
		}
		if isSnapshotExpired(item.Stored, item.TTL, now, c.stale) {
			continue
		}
		size := item.Response.Len()
		if size > 16384 || c.c <= 0 {
			continue
		}
		if elem, ok := c.items[item.Key]; ok {
			entry := elem.Value.(*arcEntry)
			if entry.loc == locB1 || entry.loc == locB2 {
				c.removeGhost(elem)
			} else {
				c.removeCachedElement(elem)
			}
		}
		c.evictExpiredFor(1, size, now)
		val := &cacheValue{
			key:      item.Key,
			response: item.Response,
			stored:   item.Stored,
			ttl:      item.TTL,
			size:     size,
		}
		entry := &arcEntry{
			key:   item.Key,
			value: val,
		}
		entry.exp.index = -1
		if item.Frequent {
			c.pushFront(locT2, entry)
		} else {
			c.pushFront(locT1, entry)
		}
		c.bytes += size
		c.upsertExpiry(entry)
		for c.t1.Len()+c.t2.Len() > c.c || c.bytes > cacheByteLimit {
			c.replace(false, c.p)
		}
		c.enforceByteLimit()
	}
}
