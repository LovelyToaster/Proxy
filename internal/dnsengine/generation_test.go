package dnsengine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

func generationReply(q *dns.Msg, last byte) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, last)}}
	return r
}

func TestQueryGenerationIsolation(t *testing.T) {
	for _, op := range []string{"flush", "reload", "refresh"} {
		t.Run(op, func(t *testing.T) {
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			e := newTestEngine(&mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
				if calls.Add(1) == 1 {
					close(started)
					<-release
					return generationReply(q, 1), nil
				}
				return generationReply(q, 2), nil
			}}, staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5})
			defer e.Close()
			g := e.current()
			q := new(dns.Msg).SetQuestion("epoch.test.", dns.TypeA)
			if op == "refresh" {
				key, _ := makeKey("default", q)
				e.cache.put(key, generationReply(q, 3), time.Now().Add(-2*time.Minute))
			}
			done := make(chan struct{})
			go func() { defer close(done); e.handle(q.Copy()) }()
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				close(release)
				t.Fatal("upstream never started")
			}
			if op == "flush" {
				if err := e.Flush(); err != nil {
					close(release)
					t.Fatal(err)
				}
			} else {
				e.Replace(newTestEngine(&mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) { return generationReply(q, 2), nil }}, staleOptions{}))
			}
			got := make(chan *dns.Msg, 1)
			go func() { got <- e.handle(q.Copy()) }()
			select {
			case a := <-got:
				close(release)
				if len(a.Answer) != 1 || !a.Answer[0].(*dns.A).A.Equal(net.IPv4(192, 0, 2, 2)) {
					t.Fatal(a)
				}
			case <-time.After(3 * time.Second):
				close(release)
				t.Fatal("new query joined old flight")
			}
			<-done
			g.live.Wait()
			if a := e.handle(q); len(a.Answer) != 1 || !a.Answer[0].(*dns.A).A.Equal(net.IPv4(192, 0, 2, 2)) {
				t.Fatal(a)
			}
		})
	}
}

func TestBoundedStaleRefresh(t *testing.T) {
	release := make(chan struct{})
	var calls atomic.Int32
	e := newTestEngine(&mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		<-release
		return generationReply(q, 1), nil
	}}, staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5})
	for i := 0; i < maxRefresh*2; i++ {
		q := new(dns.Msg).SetQuestion(fmt.Sprintf("q%d.test.", i), dns.TypeA)
		key, _ := makeKey("default", q)
		e.cache.put(key, generationReply(q, 2), time.Now().Add(-2*time.Minute))
		e.handle(q)
	}
	close(release)
	e.Close()
	if calls.Load() != maxRefresh || e.staleHits.Load() != 2*maxRefresh {
		t.Fatal(calls.Load(), e.staleHits.Load())
	}
}

func TestPreparedCacheOwnership(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cache")
	cfg := config.DNS{Enabled: true, Timeout: time.Second, Cache: config.DNSCache{Enabled: true, MaxEntries: 16, Persist: config.DNSCachePersist{File: file}}, Upstreams: map[string]config.DNSUpstream{"default": {Type: "udp", Address: "127.0.0.1:5354"}}, Rules: []config.DNSRule{{Upstream: "default"}}}
	open := func() *Engine {
		e, err := New(cfg, net.Dialer{})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := open()
	q := new(dns.Msg).SetQuestion("disk.test.", dns.TypeA)
	k, _ := makeKey("default", q)
	e.cache.put(k, generationReply(q, 1), time.Now())
	e.Close()
	candidate, err := Prepare(cfg, net.Dialer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	candidate.Close()
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	e = open()
	if e.cache.size() != 1 {
		t.Fatal("same policy cache was lost")
	}
	e.Close()
	cfg.Upstreams["default"] = config.DNSUpstream{Type: "udp", Address: "127.0.0.1:5355"}
	e = open()
	defer e.Close()
	if e.cache.size() != 0 {
		t.Fatal("restored incompatible answers")
	}
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "keep"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	e.cachePersist.File = bad
	if e.Flush() == nil {
		t.Fatal("hidden error removing disk cache")
	}
	e.cachePersist.File = file
}

type failingCacheWriter struct{}

func (failingCacheWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }
func TestPersistBufferFlushError(t *testing.T) {
	if savePersist(failingCacheWriter{}, nil) == nil {
		t.Fatal("lost final flush error")
	}
}

func TestConcurrentReloadAndFlush(t *testing.T) {
	makeEngine := func() *Engine {
		return newTestEngine(&mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) { return generationReply(q, 1), nil }}, staleOptions{})
	}
	e := makeEngine()
	defer e.Close()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				q := new(dns.Msg).SetQuestion("concurrent.test.", dns.TypeA)
				if a := e.handle(q); len(a.Answer) != 1 {
					t.Error("lost reply")
					return
				}
			}
		})
	}
	for range 30 {
		e.Replace(makeEngine())
		if err := e.Flush(); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if arc, ok := e.cache.(*arcCache); ok {
		assertARCInvariants(t, arc)
	}
}

func TestConcurrentStaleRefreshAndExpiryInvariants(t *testing.T) {
	stale := staleOptions{enabled: true, staleTTL: time.Hour, serveTTL: 5}
	e := newTestEngine(&mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
		return generationReply(q, 9), nil
	}}, stale)
	defer e.Close()

	// Preload stale entries and expired negative entries, then hammer concurrently with queries & refreshes.
	old := time.Now().Add(-2 * time.Minute)
	for i := range 32 {
		q := new(dns.Msg).SetQuestion(fmt.Sprintf("ref-%d.test.", i), dns.TypeA)
		k, _ := makeKey("default", q)
		e.cache.put(k, generationReply(q, 1), old)
	}
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 64 {
				q := new(dns.Msg).SetQuestion(fmt.Sprintf("ref-%d.test.", (id*7+i)%48), dns.TypeA)
				_ = e.handle(q)
			}
		}(g)
	}
	wg.Wait()
	e.current().live.Wait()
	if arc, ok := e.cache.(*arcCache); ok {
		assertARCInvariants(t, arc)
	}
}
