package dnsengine

import (
	"fmt"
	"math"
	"testing"
	"time"
)

func assertExpiryHeapInvariants[T any](t *testing.T, h *expiryHeap[T]) {
	t.Helper()
	for i, n := range h.nodes {
		if n == nil {
			t.Fatalf("nil node at heap index %d", i)
		}
		if n.index != i {
			t.Fatalf("heap index mismatch at %d: node.index=%d", i, n.index)
		}
		if i > 0 {
			parent := (i - 1) / 2
			if n.expiresAt.Before(h.nodes[parent].expiresAt) {
				t.Fatalf("min-heap order violated: child[%d]=%v < parent[%d]=%v",
					i, n.expiresAt, parent, h.nodes[parent].expiresAt)
			}
		}
	}
}

func TestFinalExpirySemanticsMatchesEvaluate(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)

	t.Run("positive-no-stale", func(t *testing.T) {
		f := makeCacheFixture("pos.test.", 60, false)
		val, reason := prepareCacheValue(f.key, f.resp, t0, 60)
		if reason != rejectNone {
			t.Fatalf("prepareCacheValue: %v", reason)
		}
		stale := staleOptions{}
		expAt, finite := finalExpiryTime(val.stored, val.ttl, val.negative, stale)
		if !finite || !expAt.Equal(t0.Add(60*time.Second)) {
			t.Fatalf("expAt=%v finite=%v", expAt, finite)
		}
		for _, tc := range []struct {
			at      time.Time
			wantSt  entryState
			wantExp bool
		}{
			{t0.Add(-5 * time.Minute), entryFresh, false},                      // clock rollback
			{t0, entryFresh, false},                                            // stored instant
			{t0.Add(59*time.Second + 999*time.Millisecond), entryFresh, false}, // right before boundary
			{t0.Add(60 * time.Second), entryMiss, true},                        // exact boundary
			{t0.Add(61 * time.Second), entryMiss, true},                        // past boundary
		} {
			_, gotSt := val.evaluate(f.req, tc.at, stale)
			gotExp := !tc.at.Before(expAt)
			if gotSt != tc.wantSt || gotExp != tc.wantExp {
				t.Fatalf("at=%v: eval=%v (want %v), expired=%v (want %v)",
					tc.at.Sub(t0), gotSt, tc.wantSt, gotExp, tc.wantExp)
			}
		}
	})

	t.Run("positive-finite-stale-ceil", func(t *testing.T) {
		f := makeCacheFixture("stale-ceil.test.", 60, false)
		val, _ := prepareCacheValue(f.key, f.resp, t0, 60)
		stale := staleOptions{enabled: true, staleTTL: 1500 * time.Millisecond, serveTTL: 5}
		// ceil(1.5s) == 2s -> total 62s.
		expAt, finite := finalExpiryTime(val.stored, val.ttl, val.negative, stale)
		if !finite || !expAt.Equal(t0.Add(62*time.Second)) {
			t.Fatalf("expAt=%v finite=%v, want +62s", expAt, finite)
		}
		if _, st := val.evaluate(f.req, t0.Add(61*time.Second+999*time.Millisecond), stale); st != entryStale {
			t.Fatalf("expected entryStale at +61.999s, got %v", st)
		}
		if _, st := val.evaluate(f.req, t0.Add(62*time.Second), stale); st != entryMiss {
			t.Fatalf("expected entryMiss at +62s, got %v", st)
		}
	})

	t.Run("infinite-stale-positive-only-not-negative", func(t *testing.T) {
		staleInf := staleOptions{enabled: true, staleTTL: 0, serveTTL: 5}

		pos := makeCacheFixture("inf-pos.test.", 60, false)
		posVal, _ := prepareCacheValue(pos.key, pos.resp, t0, 60)
		if _, finite := finalExpiryTime(posVal.stored, posVal.ttl, posVal.negative, staleInf); finite {
			t.Fatal("positive entry with staleTTL==0 must not have finite expiry")
		}
		if _, st := posVal.evaluate(pos.req, t0.Add(365*24*time.Hour), staleInf); st != entryStale {
			t.Fatalf("expected positive infinite-stale to remain entryStale, got %v", st)
		}

		neg := makeCacheFixture("inf-neg.test.", 60, true)
		negVal, _ := prepareCacheValue(neg.key, neg.resp, t0, 60)
		expAt, finite := finalExpiryTime(negVal.stored, negVal.ttl, negVal.negative, staleInf)
		if !finite || !expAt.Equal(t0.Add(60*time.Second)) {
			t.Fatalf("negative entry must stay finite even when staleTTL==0: expAt=%v finite=%v", expAt, finite)
		}
		if _, st := negVal.evaluate(neg.req, t0.Add(60*time.Second), staleInf); st != entryMiss {
			t.Fatalf("expected negative entry to expire at +60s, got %v", st)
		}
	})

	t.Run("large-ttl-no-overflow", func(t *testing.T) {
		stale := staleOptions{enabled: true, staleTTL: 100 * 365 * 24 * time.Hour, serveTTL: 5}
		expAt, finite := finalExpiryTime(t0, math.MaxUint32, false, stale)
		if !finite || !expAt.After(t0) {
			t.Fatalf("expected finite future time without overflow, got expAt=%v finite=%v", expAt, finite)
		}
	})
}

func TestExpiryHeapOperationsAndDeepRemoval(t *testing.T) {
	t0 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	type item struct {
		id  int
		exp expiryNode[*item]
	}

	var h expiryHeap[*item]
	const total = 500
	items := make([]*item, total)
	for i := range total {
		it := &item{id: i}
		it.exp.index = -1
		items[i] = it
		// Scrambled expiry order.
		sec := (i*73 + 17) % total
		h.upsert(&it.exp, it, t0.Add(time.Duration(sec)*time.Second), true)
	}
	assertExpiryHeapInvariants(t, &h)
	if h.len() != total {
		t.Fatalf("len=%d, want %d", h.len(), total)
	}

	// Upsert same item repeatedly (both earlier and later expiry) must keep len unchanged.
	h.upsert(&items[10].exp, items[10], t0.Add(1*time.Second), true)
	assertExpiryHeapInvariants(t, &h)
	h.upsert(&items[10].exp, items[10], t0.Add(9999*time.Second), true)
	assertExpiryHeapInvariants(t, &h)
	if h.len() != total {
		t.Fatalf("len changed after same-node upsert: %d", h.len())
	}

	// Upsert with finite=false must remove node cleanly.
	h.upsert(&items[10].exp, items[10], time.Time{}, false)
	if items[10].exp.index != -1 || items[10].exp.owner != nil || h.len() != total-1 {
		t.Fatalf("finite=false removal failed: idx=%d owner=%v len=%d", items[10].exp.index, items[10].exp.owner, h.len())
	}
	assertExpiryHeapInvariants(t, &h)

	// Deep removal from interior of the heap.
	for _, id := range []int{5, 42, 127, 250, 333, 499} {
		h.remove(&items[id].exp)
		if items[id].exp.index != -1 || items[id].exp.owner != nil {
			t.Fatalf("item %d not cleared after remove", id)
		}
		assertExpiryHeapInvariants(t, &h)
	}

	// Pop expired in non-decreasing expiry order.
	var prev time.Time
	now := t0.Add(1000 * time.Second)
	popped := 0
	for {
		it, ok := h.peekExpired(now)
		if !ok {
			break
		}
		cur := it.exp.expiresAt
		if !prev.IsZero() && cur.Before(prev) {
			t.Fatalf("out-of-order expiry pop: %v < %v", cur, prev)
		}
		prev = cur
		h.remove(&it.exp)
		popped++
		if popped%50 == 0 {
			assertExpiryHeapInvariants(t, &h)
		}
	}
	if h.len() != 0 {
		t.Fatalf("expected empty heap after popping all expired, got len=%d", h.len())
	}

	// Re-insert a few and verify clear resets every node and releases owner pointers.
	for i := range 10 {
		h.upsert(&items[i].exp, items[i], t0.Add(time.Duration(i+1)*time.Second), true)
	}
	h.clear()
	if h.len() != 0 {
		t.Fatalf("clear left len=%d", h.len())
	}
	for i := range 10 {
		if items[i].exp.index != -1 || items[i].exp.owner != nil {
			t.Fatalf("node %d not reset after clear: %s", i, fmt.Sprintf("%+v", items[i].exp))
		}
	}
}
