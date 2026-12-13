package dnsengine

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

// Freeze the periodic writer after taking its snapshot and before writing.
type pausedSnapshot struct {
	dnsCache
	once             sync.Once
	started, release chan struct{}
}

func (c *pausedSnapshot) snapshot() []cacheSnapshot {
	entries := c.dnsCache.snapshot()
	c.once.Do(func() { close(c.started); <-c.release })
	return entries
}

func TestFlushDuringPeriodicSaveAndRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "dns.dat")
	cfg := config.DNS{Enabled: true, Timeout: time.Second, Cache: config.DNSCache{Enabled: true, MaxEntries: 16, Persist: config.DNSCachePersist{File: file}}, Upstreams: map[string]config.DNSUpstream{"up": {Type: "udp", Address: "127.0.0.1:15354"}}, Rules: []config.DNSRule{{Upstream: "up"}}}
	e, err := New(cfg, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.Flush(); err != nil {
		t.Fatal("missing file", err)
	}
	q := new(dns.Msg).SetQuestion("flush.test.", dns.TypeA)
	key, _ := makeKey("up", q)
	e.cache.put(key, generationReply(q, 1), time.Now())
	c := &pausedSnapshot{dnsCache: e.cache, started: make(chan struct{}), release: make(chan struct{})}
	e.cache = c
	e.cachePersist.SyncInterval = time.Millisecond
	e.startPersistLocked()
	select {
	case <-c.started:
	case <-time.After(3 * time.Second):
		close(c.release)
		e.Close()
		t.Fatal("snapshot not started")
	}
	done := make(chan error, 1)
	go func() { done <- e.Flush() }()
	select {
	case err := <-done:
		close(c.release)
		e.Close()
		t.Fatalf("flush returned before writer finished: %v", err)
	case <-time.After(10 * time.Millisecond):
	}
	close(c.release)
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("flush blocked")
	}
	e.stopPersist()
	if e.cache.size() != 0 {
		t.Fatal("memory not cleared")
	}
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(file); err != nil {
		t.Fatal(err)
	}
	next, err := New(cfg, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if next.cache.size() != 0 {
		t.Fatal("pre-flush snapshot restored")
	}
}
