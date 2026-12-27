package stats

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type Options struct {
	StartedAt      time.Time
	RetentionDays  int
	PersistEnabled bool
	PersistFile    string
	SyncInterval   time.Duration
}

// Store maintains rolling 5-minute statistics slots and handles persistence.
type Store struct {
	mu             sync.Mutex
	startedAt      time.Time
	retentionDays  int
	persistEnabled bool
	persistFile    string
	syncInterval   time.Duration
	lastSavedAt    time.Time

	slots   []Slot
	prev    Snapshot
	hasPrev bool

	slotTCPPeak    atomic.Int64
	slotUDPPeak    atomic.Int64
	sessionTCPPeak atomic.Int64
	sessionUDPPeak atomic.Int64
	currentTCP     atomic.Int64
	currentUDP     atomic.Int64
}

func NewStore(opts Options) *Store {
	if opts.StartedAt.IsZero() {
		opts.StartedAt = time.Now()
	}
	if opts.RetentionDays < 1 {
		opts.RetentionDays = 7
	}
	return &Store{
		startedAt:      opts.StartedAt,
		retentionDays:  opts.RetentionDays,
		persistEnabled: opts.PersistEnabled,
		persistFile:    opts.PersistFile,
		syncInterval:   opts.SyncInterval,
	}
}

// ObserveTCPActive records the current active TCP connection count without locking.
func (s *Store) ObserveTCPActive(active int) {
	if s == nil {
		return
	}
	v := int64(max(0, active))
	s.currentTCP.Store(v)
	updateMaxAtomic(&s.slotTCPPeak, v)
	updateMaxAtomic(&s.sessionTCPPeak, v)
}

// ObserveUDPActive records the current active UDP session count without locking.
func (s *Store) ObserveUDPActive(active int) {
	if s == nil {
		return
	}
	v := int64(max(0, active))
	s.currentUDP.Store(v)
	updateMaxAtomic(&s.slotUDPPeak, v)
	updateMaxAtomic(&s.sessionUDPPeak, v)
}

func updateMaxAtomic(target *atomic.Int64, value int64) {
	for {
		cur := target.Load()
		if value <= cur {
			return
		}
		if target.CompareAndSwap(cur, value) {
			return
		}
	}
}

// UpdatePolicy updates hot-reloadable persistence settings while retaining history.
func (s *Store) UpdatePolicy(retentionDays int, syncInterval time.Duration, now time.Time) {
	if s == nil {
		return
	}
	if retentionDays < 1 {
		retentionDays = 7
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retentionDays = retentionDays
	s.syncInterval = syncInterval
	s.pruneLocked(now)
}

func alignSlotUnix(t time.Time) int64 {
	u := t.UTC().Unix()
	if u < 0 {
		return 0
	}
	return u - (u % BucketSeconds)
}

func (s *Store) ensureSlotLocked(slotUnix int64) *Slot {
	n := len(s.slots)
	if n > 0 && s.slots[n-1].StartUnix == slotUnix {
		return &s.slots[n-1]
	}
	if n > 0 && s.slots[n-1].StartUnix > slotUnix {
		// Clock stepped backward: locate existing slot or insert in sorted order.
		idx := sort.Search(n, func(i int) bool { return s.slots[i].StartUnix >= slotUnix })
		if idx < n && s.slots[idx].StartUnix == slotUnix {
			return &s.slots[idx]
		}
		s.slots = append(s.slots, Slot{})
		copy(s.slots[idx+1:], s.slots[idx:])
		s.slots[idx] = Slot{StartUnix: slotUnix}
		return &s.slots[idx]
	}
	s.slots = append(s.slots, Slot{StartUnix: slotUnix})
	return &s.slots[len(s.slots)-1]
}

func (s *Store) retentionWindowLocked() time.Duration {
	days := s.retentionDays
	if days < 1 {
		days = 7
	}
	return time.Duration(days) * 24 * time.Hour
}

func (s *Store) pruneLocked(now time.Time) {
	if len(s.slots) == 0 {
		return
	}
	cutoff := alignSlotUnix(now.Add(-s.retentionWindowLocked()))
	maxSlots := s.retentionDays * 24 * 12
	keep := 0
	for keep < len(s.slots) && s.slots[keep].StartUnix < cutoff {
		keep++
	}
	if maxSlots > 0 && len(s.slots)-keep > maxSlots {
		keep = len(s.slots) - maxSlots
	}
	if keep > 0 {
		copy(s.slots, s.slots[keep:])
		s.slots = s.slots[:len(s.slots)-keep]
	}
}
