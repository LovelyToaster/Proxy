package dnsengine

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type lruEntry struct {
	value cacheValue
	elem  *list.Element
	exp   expiryNode[*lruEntry]
}

type lruCache struct {
	mu          sync.Mutex
	max         int
	bytes       int
	negativeTTL uint32
	stale       staleOptions
	items       map[cacheKey]*list.Element
	lru         list.List
	expiry      expiryHeap[*lruEntry]
}

func newLRUCache(maximum int, stale staleOptions) *lruCache {
	return &lruCache{
		max:   maximum,
		stale: stale,
		items: make(map[cacheKey]*list.Element),
	}
}

func (c *lruCache) capacity() int {
	return c.max
}

func (c *lruCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *lruCache) keys() []cacheKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	keys := make([]cacheKey, 0, len(c.items))
	for key := range c.items {
		keys = append(keys, key)
	}
	return keys
}

func (c *lruCache) retain(keys map[cacheKey]struct{}) (kept, removed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	before := len(c.items)
	for key, elem := range c.items {
		if _, keep := keys[key]; !keep {
			c.remove(elem)
		}
	}
	kept = len(c.items)
	return kept, before - kept
}

func (c *lruCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expiry.clear()
	for e := c.lru.Front(); e != nil; e = e.Next() {
		item := e.Value.(*lruEntry)
		item.value = cacheValue{}
		item.elem = nil
	}
	clear(c.items)
	c.lru.Init()
	c.bytes = 0
}

func (c *lruCache) get(key cacheKey, query *dns.Msg, now time.Time) (*dns.Msg, entryState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem := c.items[key]
	if elem == nil {
		return nil, entryMiss
	}
	entry := elem.Value.(*lruEntry)
	msg, state := entry.value.evaluate(query, now, c.stale)
	if state == entryMiss {
		c.remove(elem)
		return nil, entryMiss
	}
	c.lru.MoveToFront(elem)
	return msg, state
}

func (c *lruCache) evictExpiredFor(netEntries, netBytes int, now time.Time) {
	for len(c.items)+netEntries > c.max || c.bytes+netBytes > cacheByteLimit {
		expired, ok := c.expiry.peekExpired(now)
		if !ok {
			return
		}
		c.remove(expired.elem)
	}
}

func (c *lruCache) upsertExpiry(entry *lruEntry) {
	expAt, finite := finalExpiryTime(entry.value.stored, entry.value.ttl, entry.value.negative, c.stale)
	c.expiry.upsert(&entry.exp, entry, expAt, finite)
}

func (c *lruCache) delete(key cacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem := c.items[key]; elem != nil {
		c.remove(elem)
	}
}

func (c *lruCache) put(key cacheKey, response *dns.Msg, now time.Time) putRejectReason {
	if c.max <= 0 {
		return rejectUncacheable
	}
	value, reason := prepareCacheValue(key, response, now, c.negativeTTL)
	if reason != rejectNone {
		if isValidResponseForCache(response) {
			c.delete(key)
		}
		return reason
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if prevElem := c.items[key]; prevElem != nil {
		entry := prevElem.Value.(*lruEntry)
		oldSize := entry.value.size
		// Remove self from expiry heap before evicting expired entries under byte pressure.
		c.expiry.remove(&entry.exp)
		c.evictExpiredFor(0, value.size-oldSize, now)
		c.bytes += value.size - oldSize
		entry.value = value
		c.lru.MoveToFront(prevElem)
		c.upsertExpiry(entry)
		for len(c.items) > c.max || c.bytes > cacheByteLimit {
			c.remove(c.lru.Back())
		}
		return rejectNone
	}

	c.evictExpiredFor(1, value.size, now)
	entry := &lruEntry{value: value}
	entry.exp.index = -1
	elem := c.lru.PushFront(entry)
	entry.elem = elem
	c.items[key] = elem
	c.bytes += value.size
	c.upsertExpiry(entry)
	for len(c.items) > c.max || c.bytes > cacheByteLimit {
		c.remove(c.lru.Back())
	}
	return rejectNone
}

func (c *lruCache) remove(item *list.Element) {
	if item == nil {
		return
	}
	entry := item.Value.(*lruEntry)
	delete(c.items, entry.value.key)
	c.bytes -= entry.value.size
	c.expiry.remove(&entry.exp)
	c.lru.Remove(item)
	entry.value = cacheValue{}
	entry.elem = nil
}

func (c *lruCache) snapshot() []cacheSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	res := make([]cacheSnapshot, 0, len(c.items))
	for e := c.lru.Front(); e != nil; e = e.Next() {
		val := &e.Value.(*lruEntry).value
		if val.response == nil || val.negative {
			continue
		}
		res = append(res, cacheSnapshot{
			Key:      val.key,
			Response: val.response.Copy(),
			Stored:   val.stored,
			TTL:      val.ttl,
			Frequent: false,
		})
	}
	return res
}

func (c *lruCache) restore(items []cacheSnapshot, now time.Time) {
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
		if size > 16384 || c.max <= 0 {
			continue
		}
		if previous := c.items[item.Key]; previous != nil {
			c.remove(previous)
		}
		c.evictExpiredFor(1, size, now)
		val := cacheValue{
			key:      item.Key,
			response: item.Response,
			stored:   item.Stored,
			ttl:      item.TTL,
			size:     size,
		}
		entry := &lruEntry{value: val}
		entry.exp.index = -1
		elem := c.lru.PushFront(entry)
		entry.elem = elem
		c.items[item.Key] = elem
		c.bytes += size
		c.upsertExpiry(entry)
		for len(c.items) > c.max || c.bytes > cacheByteLimit {
			c.remove(c.lru.Back())
		}
	}
}
