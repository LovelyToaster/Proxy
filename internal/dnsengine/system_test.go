package dnsengine

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/systemdns"
)

func TestRecoveryDiagnosticsDNSRefreshFailure(t *testing.T) {
	previous := logging.Status().Current
	_, _ = logging.SetTemporaryLevel("debug")
	defer func() { _, _ = logging.SetTemporaryLevel(previous) }()
	start := logbuffer.Default.Read(0).Next
	engine := newTestEngine(&mockUpstream{fn: func(*dns.Msg) (*dns.Msg, error) {
		return nil, errors.New("private upstream address")
	}}, staleOptions{enabled: true, staleTTL: time.Hour})
	defer engine.Close()
	query := new(dns.Msg).SetQuestion("private-query.invalid.", dns.TypeA)
	key, _ := makeKey("default", query)
	if reason := engine.cache.put(key, systemTestAnswer(query, "192.0.2.1"), time.Now().Add(-61*time.Second)); reason != rejectNone {
		t.Fatalf("seed stale entry: %v", reason)
	}
	for range 2 {
		if answer, outcome := engine.answer(query); answer == nil || outcome != outcomeStale {
			t.Fatalf("stale answer=%v outcome=%v", answer, outcome)
		}
		engine.current().live.Wait()
	}
	count := 0
	for _, event := range logbuffer.Default.Read(start).Entries {
		if strings.Contains(event.Text, "DNS 后台刷新未更新缓存") {
			count++
			if event.Level != "debug" || !strings.Contains(event.Text, "reason=upstream_error") || strings.Contains(event.Text, "private") {
				t.Fatalf("invalid refresh diagnostic: %s", event.Text)
			}
		}
	}
	if count != 1 {
		t.Fatalf("two refresh failures emitted %d diagnostics, want 1", count)
	}
}

func systemTestAnswer(q *dns.Msg, address string) *dns.Msg {
	response := new(dns.Msg).SetReply(q)
	record, _ := dns.NewRR(q.Question[0].Name + " 60 IN A " + address)
	response.Answer = []dns.RR{record}
	return response
}

func assertSystemDNSAnswer(t *testing.T, msg *dns.Msg, address string) {
	t.Helper()
	if msg == nil || len(msg.Answer) != 1 {
		t.Fatalf("expected A %s, got %v", address, msg)
	}
	if answer, ok := msg.Answer[0].(*dns.A); !ok || answer.A.String() != address {
		t.Fatalf("expected A %s, got %v", address, msg.Answer)
	}
}

func TestSystemDNSSelectionDiscoveryFailure(t *testing.T) {
	var calls atomic.Int32
	fixture := func(answer string) netip.AddrPort {
		return udpFixture(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			calls.Add(1)
			_ = w.WriteMsg(systemTestAnswer(q, answer))
		}))
	}
	defaultServer := systemdns.Server{Address: fixture("192.0.2.2"), Default: true}
	corpServer := systemdns.Server{Address: fixture("192.0.2.1"), Domains: []string{"corp.invalid"}}
	servers := []systemdns.Server{defaultServer}
	var discoveryErr error
	sys := &systemUpstream{timeout: time.Second, discover: func(context.Context) ([]systemdns.Server, error) {
		return servers, discoveryErr
	}}
	engine := newTestEngine(sys, staleOptions{enabled: true, staleTTL: time.Hour})
	engine.fallback = "backup"
	engine.upstreams["backup"] = &mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
		return systemTestAnswer(q, "192.0.2.3"), nil
	}}
	defer engine.Close()
	corp := new(dns.Msg).SetQuestion("portal.corp.invalid.", dns.TypeA)
	public := new(dns.Msg).SetQuestion("public.invalid.", dns.TypeA)
	check := func(q *dns.Msg, want string, wantOutcome queryOutcome) {
		t.Helper()
		answer, outcome := engine.answer(q)
		assertSystemDNSAnswer(t, answer, want)
		if outcome != wantOutcome {
			t.Fatalf("%s outcome=%v, want %v", q.Question[0].Name, outcome, wantOutcome)
		}
	}
	check(corp, "192.0.2.2", outcomeUpstream)
	servers = []systemdns.Server{corpServer, defaultServer}
	sys.refreshed = time.Time{}
	check(corp, "192.0.2.1", outcomeUpstream)
	check(public, "192.0.2.2", outcomeUpstream)
	stale := new(dns.Msg).SetQuestion("stale.corp.invalid.", dns.TypeA)
	policy := sys.selectFor(t.Context(), stale.Question[0].Name).cacheKeyPolicy("default")
	key, _ := makeKey(policy, stale)
	if reason := engine.cache.put(key, systemTestAnswer(stale, "192.0.2.1"), time.Now().Add(-61*time.Second)); reason != rejectNone {
		t.Fatalf("seed stale system entry: %v", reason)
	}
	before := calls.Load()
	servers, discoveryErr = nil, errors.New("system resolver discovery offline")
	sys.refreshed = time.Time{}
	check(corp, "192.0.2.1", outcomeFresh)
	check(public, "192.0.2.2", outcomeFresh)
	check(stale, "192.0.2.1", outcomeStale)
	check(new(dns.Msg).SetQuestion("unseen.corp.invalid.", dns.TypeA), "192.0.2.3", outcomeUpstream)
	engine.current().live.Wait()
	if got := calls.Load(); got != before {
		t.Fatalf("failed discovery used old sockets: %d additional exchanges", got-before)
	}
	servers, discoveryErr = []systemdns.Server{corpServer}, nil
	sys.refreshed = time.Time{}
	check(public, "192.0.2.3", outcomeUpstream)
}

func TestSystemDNSSelectionKeepsRefreshInSelectedNamespace(t *testing.T) {
	fixture := func(answer string) netip.AddrPort {
		return udpFixture(t, dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			_ = w.WriteMsg(systemTestAnswer(q, answer))
		}))
	}
	current := fixture("192.0.2.1")
	sys := &systemUpstream{timeout: time.Second, discover: func(context.Context) ([]systemdns.Server, error) {
		return []systemdns.Server{{Address: current, Default: true}}, nil
	}}
	engine := newTestEngine(sys, staleOptions{})
	defer engine.Close()
	query := new(dns.Msg).SetQuestion("switch.invalid.", dns.TypeA)
	previous := sys.selectFor(t.Context(), query.Question[0].Name)
	oldKey, _ := makeKey(previous.cacheKeyPolicy("default"), query)
	current, sys.refreshed = fixture("192.0.2.2"), time.Time{}
	next := sys.selectFor(t.Context(), query.Question[0].Name)
	newKey, _ := makeKey(next.cacheKeyPolicy("default"), query)
	if oldKey == newKey {
		t.Fatal("network change reused the cache namespace")
	}
	response, err := previous.Exchange(query)
	if err != nil {
		t.Fatal(err)
	}
	assertSystemDNSAnswer(t, response, "192.0.2.1")
	generation := engine.current()
	engine.refreshAsync(generation, "default", oldKey, previous, "", nil)
	generation.live.Wait()
	response, state := engine.cache.get(oldKey, query, time.Now())
	if state != entryFresh {
		t.Fatalf("selected namespace was not refreshed: %v", state)
	}
	assertSystemDNSAnswer(t, response, "192.0.2.1")
	if _, state := engine.cache.get(newKey, query, time.Now()); state != entryMiss {
		t.Fatalf("refresh wrote into the replacement namespace: %v", state)
	}
	response, _ = engine.answer(query)
	assertSystemDNSAnswer(t, response, "192.0.2.2")
}
