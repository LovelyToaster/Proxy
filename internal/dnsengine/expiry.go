package dnsengine

import (
	"math"
	"time"
)

const maxDurationSeconds = uint64(math.MaxInt64 / int64(time.Second))

// expiryLifetimeSeconds computes the total servable lifetime (in whole seconds) for a cache entry.
// Positive entries with Serve-Stale enabled and staleTTL == 0 have no finite expiry (finite == false).
// Negative entries never use Serve-Stale and always expire after ttl seconds.
func expiryLifetimeSeconds(ttl uint32, negative bool, stale staleOptions) (seconds uint64, finite bool) {
	if !negative && stale.enabled && stale.staleTTL == 0 {
		return 0, false
	}
	limit := uint64(ttl)
	if !negative && stale.enabled && stale.staleTTL > 0 {
		limit += uint64(math.Ceil(stale.staleTTL.Seconds()))
	}
	return limit, true
}

func addSecondsSafe(base time.Time, secs uint64) time.Time {
	for secs > 0 {
		chunk := min(secs, maxDurationSeconds)
		base = base.Add(time.Duration(chunk) * time.Second)
		secs -= chunk
	}
	return base
}

// finalExpiryTime returns the exact instant at which an entry ceases to be servable
// (matching cacheAge whole-second truncation semantics) and whether that expiry is finite.
func finalExpiryTime(stored time.Time, ttl uint32, negative bool, stale staleOptions) (time.Time, bool) {
	secs, finite := expiryLifetimeSeconds(ttl, negative, stale)
	if !finite {
		return time.Time{}, false
	}
	return addSecondsSafe(stored, secs), true
}

// isEntryFinalExpired reports whether an entry with the given stored time, TTL, and negative flag
// is no longer servable at now.
func isEntryFinalExpired(stored time.Time, ttl uint32, negative bool, stale staleOptions, now time.Time) bool {
	expiresAt, finite := finalExpiryTime(stored, ttl, negative, stale)
	if !finite {
		return false
	}
	return !now.Before(expiresAt)
}

type expiryNode[T any] struct {
	expiresAt time.Time
	owner     T
	index     int // index inside expiryHeap.nodes; -1 when not indexed
}

func (n *expiryNode[T]) resetUnindexed() {
	var zero T
	n.expiresAt = time.Time{}
	n.owner = zero
	n.index = -1
}

type expiryHeap[T any] struct {
	nodes []*expiryNode[T]
}

func (h *expiryHeap[T]) len() int {
	return len(h.nodes)
}

func (h *expiryHeap[T]) clear() {
	for i, n := range h.nodes {
		n.resetUnindexed()
		h.nodes[i] = nil
	}
	h.nodes = h.nodes[:0]
}

func (h *expiryHeap[T]) upsert(node *expiryNode[T], owner T, expiresAt time.Time, finite bool) {
	if !finite {
		if node.index >= 0 {
			h.remove(node)
		} else {
			node.resetUnindexed()
		}
		return
	}
	if node.index >= 0 {
		node.owner = owner
		node.expiresAt = expiresAt
		h.fix(node.index)
		return
	}
	node.owner = owner
	node.expiresAt = expiresAt
	node.index = len(h.nodes)
	h.nodes = append(h.nodes, node)
	h.up(node.index)
}

func (h *expiryHeap[T]) remove(node *expiryNode[T]) {
	i := node.index
	if i < 0 || i >= len(h.nodes) || h.nodes[i] != node {
		return
	}
	last := len(h.nodes) - 1
	if i != last {
		moved := h.nodes[last]
		h.nodes[i] = moved
		moved.index = i
	}
	h.nodes[last] = nil
	h.nodes = h.nodes[:last]
	node.resetUnindexed()
	if i < len(h.nodes) {
		h.fix(i)
	}
}

func (h *expiryHeap[T]) peekExpired(now time.Time) (T, bool) {
	if len(h.nodes) == 0 {
		var zero T
		return zero, false
	}
	top := h.nodes[0]
	if now.Before(top.expiresAt) {
		var zero T
		return zero, false
	}
	return top.owner, true
}

func (h *expiryHeap[T]) fix(i int) {
	if !h.down(i) {
		h.up(i)
	}
}

func (h *expiryHeap[T]) up(j int) {
	for {
		i := (j - 1) / 2
		if i == j || !h.nodes[j].expiresAt.Before(h.nodes[i].expiresAt) {
			break
		}
		h.swap(i, j)
		j = i
	}
}

func (h *expiryHeap[T]) down(i0 int) bool {
	n := len(h.nodes)
	i := i0
	for {
		j1 := 2*i + 1
		if j1 >= n || j1 < 0 {
			break
		}
		j := j1
		if j2 := j1 + 1; j2 < n && h.nodes[j2].expiresAt.Before(h.nodes[j1].expiresAt) {
			j = j2
		}
		if !h.nodes[j].expiresAt.Before(h.nodes[i].expiresAt) {
			break
		}
		h.swap(i, j)
		i = j
	}
	return i > i0
}

func (h *expiryHeap[T]) swap(i, j int) {
	ni, nj := h.nodes[i], h.nodes[j]
	h.nodes[i], h.nodes[j] = nj, ni
	nj.index = i
	ni.index = j
}
