package stats

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorePersistenceAcrossRestartAndPruning(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "data", "stats.dat")
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	s1 := NewStore(Options{
		StartedAt:      t0,
		RetentionDays:  7,
		PersistEnabled: true,
		PersistFile:    file,
	})
	// Old slot (9 days before t1) and recent slot (1 hour before t1).
	s1.Collect(t0, Snapshot{
		TCPConnected: map[string]uint64{"direct": 5},
		TCPIPv4:      5,
	})
	tRecent := t0.Add(8*24*time.Hour + 23*time.Hour)
	s1.Collect(tRecent, Snapshot{
		TCPConnected: map[string]uint64{"direct": 15, "proxy": 4},
		TCPIPv4:      15,
		TCPIPv6:      4,
		TCPErrors:    TCPErrors{DialFailed: 2},
		DNSEnabled:   true,
		DNS: DNSCounters{
			Queries:   50,
			CacheHits: 40,
			Upstreams: map[string]DNSUpstreamCounters{
				"mainland": {Requests: 10, Failures: 1, LatencyCount: 10, LatencyTotalNs: 10 * uint64(12*time.Millisecond)},
			},
		},
	})
	if err := s1.Save(tRecent); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	// Simulate process restart 1 hour later: monotonic counters start from 0 again.
	tRestart := tRecent.Add(time.Hour)
	s2 := NewStore(Options{
		StartedAt:      tRestart,
		RetentionDays:  7,
		PersistEnabled: true,
		PersistFile:    file,
	})
	if err := s2.Load(tRestart); err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	snapAfterRestart := Snapshot{
		TCPConnected: map[string]uint64{"direct": 3},
		TCPIPv4:      3,
		DNSEnabled:   true,
		DNS:          DNSCounters{Queries: 10, CacheHits: 8},
	}
	rep24h, err := s2.Query(Range24H, tRestart, snapAfterRestart, LiveContext{})
	if err != nil {
		t.Fatalf("Query 24h after restart failed: %v", err)
	}
	// Old 9-day slot was pruned; recent slot (10 direct + 4 proxy) + new (3 direct) = 17 TCP.
	if rep24h.Summary.TCP.Connections != 17 {
		t.Fatalf("24h TCP connections=%d want 17", rep24h.Summary.TCP.Connections)
	}
	if rep24h.Summary.DNS.Queries != 60 || rep24h.Summary.DNS.CacheHits != 48 {
		t.Fatalf("24h DNS=%+v want queries=60 hits=48", rep24h.Summary.DNS)
	}
	if rep24h.LastSavedAt == nil {
		t.Fatalf("expected LastSavedAt to be restored from disk")
	}

	// Session range must only reflect counters since restart.
	repSession, err := s2.Query(RangeSession, tRestart, snapAfterRestart, LiveContext{})
	if err != nil {
		t.Fatalf("Query session failed: %v", err)
	}
	if repSession.Summary.TCP.Connections != 3 || repSession.Summary.DNS.Queries != 10 {
		t.Fatalf("session summary leaked pre-restart counts: tcp=%d dns=%d", repSession.Summary.TCP.Connections, repSession.Summary.DNS.Queries)
	}
}

func TestStoreLoadCorruptFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "stats.dat")
	if err := os.WriteFile(file, []byte("not-a-valid-stats-file"), 0o600); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	s := NewStore(Options{
		StartedAt:      time.Now(),
		RetentionDays:  7,
		PersistEnabled: true,
		PersistFile:    file,
	})
	if err := s.Load(time.Now()); err == nil {
		t.Fatalf("expected error loading corrupt file")
	}
	// Store must remain usable even after Load error.
	rep, err := s.Query(Range1H, time.Now(), Snapshot{TCPConnected: map[string]uint64{"direct": 1}}, LiveContext{})
	if err != nil || rep.Summary.TCP.Connections != 1 {
		t.Fatalf("store unusable after corrupt load: err=%v tcp=%d", err, rep.Summary.TCP.Connections)
	}
}
