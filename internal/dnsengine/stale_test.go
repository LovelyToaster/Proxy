package dnsengine

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

type mockUpstream struct {
	fn func(*dns.Msg) (*dns.Msg, error)
}

func (m *mockUpstream) Exchange(req *dns.Msg) (*dns.Msg, error) {
	return m.fn(req)
}

func (m *mockUpstream) Address() string {
	return "mock://127.0.0.1"
}

func (m *mockUpstream) Close() error {
	return nil
}

func newTestEngine(mock upstream.Upstream, stale staleOptions) *Engine {
	cache := newARCCache(64, stale)
	e := &Engine{
		upstreams: map[string]upstream.Upstream{
			"default": mock,
		},
		rules: []config.DNSRule{
			{Upstream: "default"},
		},
		cache:   cache,
		workers: make(chan struct{}, 128),
	}
	return e
}

func TestEngineServeStaleAsyncRefresh(t *testing.T) {
	var upstreamCalls atomic.Uint64
	var currentIP atomic.Pointer[string]
	ip1 := "1.1.1.1"
	ip2 := "2.2.2.2"
	currentIP.Store(&ip1)

	mock := &mockUpstream{
		fn: func(req *dns.Msg) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			resp := new(dns.Msg)
			resp.SetReply(req)
			ip := *currentIP.Load()
			rr, _ := dns.NewRR(fmt.Sprintf("%s 10 IN A %s", req.Question[0].Name, ip))
			resp.Answer = []dns.RR{rr}
			return resp, nil
		},
	}

	staleOpts := staleOptions{
		enabled:  true,
		staleTTL: 3600 * time.Second,
		serveTTL: 5,
	}
	e := newTestEngine(mock, staleOpts)

	req := new(dns.Msg).SetQuestion("stale.test.", dns.TypeA)
	key, _ := makeKey("default", req)

	// Pre-populate cache with an entry that was stored 20s ago (TTL was 10s, so it is stale)
	storedTime := time.Now().Add(-20 * time.Second)
	resp1 := new(dns.Msg).SetReply(req)
	rr1, _ := dns.NewRR("stale.test. 10 IN A 1.1.1.1")
	resp1.Answer = []dns.RR{rr1}
	e.cache.put(key, resp1, storedTime)

	// Now current upstream IP changes to 2.2.2.2
	currentIP.Store(&ip2)

	// 1. Query: Cache is stale!
	// It should immediately return the stale answer (1.1.1.1) with serve_ttl=5,
	// and record a cache hit and stale hit.
	answer := e.handle(req)
	if len(answer.Answer) != 1 {
		t.Fatalf("expected 1 answer, got %v", answer)
	}
	aRecord := answer.Answer[0].(*dns.A)
	if aRecord.A.String() != "1.1.1.1" {
		t.Fatalf("expected stale response 1.1.1.1, got %s", aRecord.A.String())
	}
	if aRecord.Hdr.Ttl != 5 {
		t.Fatalf("expected rewritten serve_ttl 5, got %d", aRecord.Hdr.Ttl)
	}

	status := e.Status()
	if status.CacheHits != 1 || status.StaleHits != 1 {
		t.Fatalf("expected 1 hit and 1 stale hit, got hits=%d, staleHits=%d", status.CacheHits, status.StaleHits)
	}

	// 2. Wait for async refresh in background to complete
	deadline := time.Now().Add(2 * time.Second)
	refreshed := false
	for time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		if upstreamCalls.Load() > 0 {
			refreshed = true
			break
		}
	}
	if !refreshed {
		t.Fatal("background refresh was not triggered")
	}

	// Allow a moment for cache.put in background to settle
	time.Sleep(50 * time.Millisecond)

	// 3. Next query should hit the fresh cache updated with 2.2.2.2!
	answer2 := e.handle(req)
	aRecord2 := answer2.Answer[0].(*dns.A)
	if aRecord2.A.String() != "2.2.2.2" {
		t.Fatalf("expected fresh response 2.2.2.2 after async refresh, got %s", aRecord2.A.String())
	}
	if aRecord2.Hdr.Ttl != 10 {
		t.Fatalf("expected full TTL 10 on fresh cache, got %d", aRecord2.Hdr.Ttl)
	}
}

func TestEngineServeStaleSingleFlight(t *testing.T) {
	var upstreamCalls atomic.Uint64
	blockUpstream := make(chan struct{})

	mock := &mockUpstream{
		fn: func(req *dns.Msg) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			<-blockUpstream // delay upstream response
			resp := new(dns.Msg).SetReply(req)
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 9.9.9.9", req.Question[0].Name))
			resp.Answer = []dns.RR{rr}
			return resp, nil
		},
	}

	staleOpts := staleOptions{
		enabled:  true,
		staleTTL: 3600 * time.Second,
		serveTTL: 5,
	}
	e := newTestEngine(mock, staleOpts)

	req := new(dns.Msg).SetQuestion("singleflight.test.", dns.TypeA)
	key, _ := makeKey("default", req)

	// Seed stale entry
	storedTime := time.Now().Add(-20 * time.Second)
	resp1 := new(dns.Msg).SetReply(req)
	rr1, _ := dns.NewRR("singleflight.test. 10 IN A 1.2.3.4")
	resp1.Answer = []dns.RR{rr1}
	e.cache.put(key, resp1, storedTime)

	// Launch 50 concurrent requests
	const concurrent = 50
	var wg sync.WaitGroup
	wg.Add(concurrent)

	for range concurrent {
		go func() {
			defer wg.Done()
			ans := e.handle(req)
			if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
				t.Errorf("expected immediate stale answer, got %v", ans)
			}
		}()
	}

	// All 50 queries should return almost instantly with the stale answer
	wg.Wait()

	// Wait a moment to ensure async calls have reached singleflight
	time.Sleep(50 * time.Millisecond)

	// Verify upstream was invoked at most ONCE
	if calls := upstreamCalls.Load(); calls != 1 {
		t.Fatalf("expected singleflight to allow only 1 upstream call, got %d", calls)
	}

	// Unblock upstream
	close(blockUpstream)
}

func TestEngineUpstreamFailureReturnsStale(t *testing.T) {
	// RFC 8767: If upstream fails (returns error or SERVFAIL), return stale cache if available
	mock := &mockUpstream{
		fn: func(req *dns.Msg) (*dns.Msg, error) {
			return nil, errors.New("upstream network timeout")
		},
	}

	staleOpts := staleOptions{
		enabled:  true,
		staleTTL: 3600 * time.Second,
		serveTTL: 5,
	}
	e := newTestEngine(mock, staleOpts)

	req := new(dns.Msg).SetQuestion("failover.test.", dns.TypeA)
	key, _ := makeKey("default", req)

	// Put stale entry in cache
	storedTime := time.Now().Add(-20 * time.Second)
	resp := new(dns.Msg).SetReply(req)
	rr, _ := dns.NewRR("failover.test. 10 IN A 5.5.5.5")
	resp.Answer = []dns.RR{rr}
	e.cache.put(key, resp, storedTime)

	// Query: Since it's stale, it serves stale immediately.
	ans := e.handle(req)
	if len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "5.5.5.5" {
		t.Fatalf("expected stale response on upstream failure, got %v", ans)
	}

	status := e.Status()
	if status.StaleHits < 1 {
		t.Fatalf("expected stale hits recorded, got %d", status.StaleHits)
	}
}

func TestEngineExpiredNegativeRefreshesSynchronously(t *testing.T) {
	var upstreamCalls atomic.Uint64
	mock := &mockUpstream{
		fn: func(req *dns.Msg) (*dns.Msg, error) {
			upstreamCalls.Add(1)
			resp := new(dns.Msg).SetReply(req)
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 3.3.3.3", req.Question[0].Name))
			resp.Answer = []dns.RR{rr}
			return resp, nil
		},
	}

	staleOpts := staleOptions{
		enabled:  true,
		staleTTL: 24 * time.Hour,
		serveTTL: 5,
	}
	e := newTestEngine(mock, staleOpts)
	e.cache.(*arcCache).negativeTTL = 10

	req := new(dns.Msg).SetQuestion("newly-created.test.", dns.TypeA)
	key, _ := makeKey("default", req)

	// Seed an expired NXDOMAIN (stored 20s ago, negativeTTL=10s)
	nxResp := new(dns.Msg).SetRcode(req, dns.RcodeNameError)
	if reason := e.cache.put(key, nxResp, time.Now().Add(-20*time.Second)); reason != rejectNone {
		t.Fatalf("expected NXDOMAIN to cache, got %v", reason)
	}

	// Next query must NOT serve stale NXDOMAIN; it must synchronously fetch 3.3.3.3
	ans := e.handle(req)
	if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 1 {
		t.Fatalf("expected fresh A record after negative TTL expiry, got rcode=%s answers=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
	}
	if ip := ans.Answer[0].(*dns.A).A.String(); ip != "3.3.3.3" {
		t.Fatalf("expected 3.3.3.3, got %s", ip)
	}
	if calls := upstreamCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 synchronous upstream call, got %d", calls)
	}
	status := e.Status()
	if status.StaleHits != 0 {
		t.Fatalf("expected 0 stale hits for expired negative entry, got %d", status.StaleHits)
	}
}

func TestEngineServeStaleEvictsOnValidUncacheableRefresh(t *testing.T) {
	staleOpts := staleOptions{
		enabled:  true,
		staleTTL: 24 * time.Hour,
		serveTTL: 5,
	}

	type testCase struct {
		name        string
		qtype       uint16
		negativeTTL uint32
		seedRR      string
		makeRefresh func(req *dns.Msg) *dns.Msg
		checkFresh  func(t *testing.T, ans *dns.Msg)
		wantNoSOA   bool
	}

	cases := []testCase{
		{
			name:        "ttl0_positive_hosts_answer",
			qtype:       dns.TypeAAAA,
			negativeTTL: 60,
			seedRR:      "hosts.test. 300 IN AAAA 2001:db8::1",
			makeRefresh: func(req *dns.Msg) *dns.Msg {
				resp := new(dns.Msg).SetReply(req)
				rr, _ := dns.NewRR("hosts.test. 0 IN AAAA fd00::13")
				resp.Answer = []dns.RR{rr}
				return resp
			},
			checkFresh: func(t *testing.T, ans *dns.Msg) {
				t.Helper()
				if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 1 {
					t.Fatalf("expected 1 AAAA answer, got rcode=%s len=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
				}
				rec := ans.Answer[0].(*dns.AAAA)
				if rec.AAAA.String() != "fd00::13" || rec.Hdr.Ttl != 0 {
					t.Fatalf("expected fd00::13 TTL=0, got %s TTL=%d", rec.AAAA, rec.Hdr.Ttl)
				}
			},
		},
		{
			name:        "nodata_without_soa_when_negative_ttl_zero",
			qtype:       dns.TypeHTTPS,
			negativeTTL: 0,
			seedRR:      `hosts.test. 300 IN HTTPS 1 . alpn="h2"`,
			makeRefresh: func(req *dns.Msg) *dns.Msg {
				return new(dns.Msg).SetReply(req)
			},
			checkFresh: func(t *testing.T, ans *dns.Msg) {
				t.Helper()
				if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 0 {
					t.Fatalf("expected NOERROR NODATA, got rcode=%s answers=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
				}
			},
			wantNoSOA: true,
		},
		{
			name:        "nodata_with_zero_soa_minttl",
			qtype:       dns.TypeAAAA,
			negativeTTL: 60,
			seedRR:      "hosts.test. 300 IN AAAA 2001:db8::1",
			makeRefresh: func(req *dns.Msg) *dns.Msg {
				resp := new(dns.Msg).SetReply(req)
				soa, _ := dns.NewRR("hosts.test. 60 IN SOA ns.hosts.test. admin.hosts.test. 1 30 30 30 0")
				resp.Ns = []dns.RR{soa}
				return resp
			},
			checkFresh: func(t *testing.T, ans *dns.Msg) {
				t.Helper()
				if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 0 {
					t.Fatalf("expected NOERROR NODATA, got rcode=%s answers=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
				}
			},
		},
		{
			name:        "nxdomain_without_soa_when_negative_ttl_zero",
			qtype:       dns.TypeA,
			negativeTTL: 0,
			seedRR:      "hosts.test. 300 IN A 198.51.100.1",
			makeRefresh: func(req *dns.Msg) *dns.Msg {
				return new(dns.Msg).SetRcode(req, dns.RcodeNameError)
			},
			checkFresh: func(t *testing.T, ans *dns.Msg) {
				t.Helper()
				if ans.Rcode != dns.RcodeNameError || len(ans.Answer) != 0 {
					t.Fatalf("expected NXDOMAIN, got rcode=%s answers=%d", dns.RcodeToString[ans.Rcode], len(ans.Answer))
				}
			},
			wantNoSOA: true,
		},
	}

	for _, algo := range []string{"arc", "lru"} {
		for _, tc := range cases {
			t.Run(algo+"/"+tc.name, func(t *testing.T) {
				var upstreamCalls atomic.Uint64
				refreshed := make(chan struct{}, 4)
				mock := &mockUpstream{
					fn: func(req *dns.Msg) (*dns.Msg, error) {
						upstreamCalls.Add(1)
						select {
						case refreshed <- struct{}{}:
						default:
						}
						return tc.makeRefresh(req), nil
					},
				}

				cache := newCacheWithOptions(cacheOptions{
					algorithm:   algo,
					maxEntries:  64,
					negativeTTL: tc.negativeTTL,
					stale:       staleOpts,
				})
				e := &Engine{
					upstreams: map[string]upstream.Upstream{"default": mock},
					rules:     []config.DNSRule{{Upstream: "default"}},
					cache:     cache,
					workers:   make(chan struct{}, 128),
				}

				req := new(dns.Msg).SetQuestion("hosts.test.", tc.qtype)
				key, ok := makeKey("default", req)
				if !ok {
					t.Fatal("expected cacheable query")
				}
				seedResp := new(dns.Msg).SetReply(req)
				rr, err := dns.NewRR(tc.seedRR)
				if err != nil {
					t.Fatalf("dns.NewRR: %v", err)
				}
				seedResp.Answer = []dns.RR{rr}
				if reason := e.cache.put(key, seedResp, time.Now().Add(-10*time.Minute)); reason != rejectNone {
					t.Fatalf("seed put rejected: %v", reason)
				}

				// 1. First query serves stale (TTL=5) and triggers async refresh.
				first := e.handle(req)
				if len(first.Answer) != 1 || first.Answer[0].Header().Ttl != 5 {
					t.Fatalf("expected initial stale response with TTL=5, got %v", first)
				}

				select {
				case <-refreshed:
				case <-time.After(2 * time.Second):
					t.Fatal("background refresh did not run")
				}

				// Wait until the background refresh finishes updating/evicting the cache.
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) && e.CachedEntries() > 0 {
					time.Sleep(10 * time.Millisecond)
				}
				if got := e.CachedEntries(); got != 0 {
					t.Fatalf("expected stale cache entry to be evicted after refresh, cached=%d", got)
				}

				// 2. Subsequent query must hit upstream directly and never stay stuck on stale.
				second := e.handle(req)
				tc.checkFresh(t, second)
				if got := e.CachedEntries(); got != 0 {
					t.Fatalf("expected uncacheable TTL=0/no-SOA response not to be cached, cached=%d", got)
				}
				if calls := upstreamCalls.Load(); calls != 2 {
					t.Fatalf("expected 2 upstream calls (async refresh + direct query), got %d", calls)
				}
				st := e.Status()
				if st.StaleHits != 1 {
					t.Fatalf("expected exactly 1 stale hit, got %d", st.StaleHits)
				}
				if tc.wantNoSOA {
					if st.NegativeNoSOA == 0 {
						t.Fatalf("expected NegativeNoSOA > 0, got %+v", st)
					}
				} else if st.UncacheableResponses == 0 {
					t.Fatalf("expected UncacheableResponses > 0, got %+v", st)
				}
			})
		}
	}
}

func TestEngineServeStalePreservesOnErrorOrInvalidRefresh(t *testing.T) {
	staleOpts := staleOptions{
		enabled:  true,
		staleTTL: 24 * time.Hour,
		serveTTL: 5,
	}

	cases := []struct {
		name     string
		fallback bool
		primary  func(req *dns.Msg) (*dns.Msg, error)
	}{
		{
			name: "truncated_response",
			primary: func(req *dns.Msg) (*dns.Msg, error) {
				resp := new(dns.Msg).SetReply(req)
				resp.Truncated = true
				rr, _ := dns.NewRR("keep.test. 0 IN A 2.2.2.2")
				resp.Answer = []dns.RR{rr}
				return resp, nil
			},
		},
		{
			name: "refused_response",
			primary: func(req *dns.Msg) (*dns.Msg, error) {
				return new(dns.Msg).SetRcode(req, dns.RcodeRefused), nil
			},
		},
		{
			name: "servfail_response",
			primary: func(req *dns.Msg) (*dns.Msg, error) {
				return new(dns.Msg).SetRcode(req, dns.RcodeServerFailure), nil
			},
		},
		{
			name: "network_error",
			primary: func(req *dns.Msg) (*dns.Msg, error) {
				return nil, errors.New("timeout")
			},
		},
		{
			name:     "fallback_answer",
			fallback: true,
			primary: func(req *dns.Msg) (*dns.Msg, error) {
				return nil, errors.New("primary down")
			},
		},
	}

	for _, algo := range []string{"arc", "lru"} {
		for _, tc := range cases {
			t.Run(algo+"/"+tc.name, func(t *testing.T) {
				done := make(chan struct{}, 2)
				upstreams := map[string]upstream.Upstream{
					"default": &mockUpstream{
						fn: func(req *dns.Msg) (*dns.Msg, error) {
							resp, err := tc.primary(req)
							if !tc.fallback {
								select {
								case done <- struct{}{}:
								default:
								}
							}
							return resp, err
						},
					},
				}
				fallbackName := ""
				if tc.fallback {
					fallbackName = "backup"
					upstreams["backup"] = &mockUpstream{
						fn: func(req *dns.Msg) (*dns.Msg, error) {
							resp := new(dns.Msg).SetReply(req)
							rr, _ := dns.NewRR("keep.test. 0 IN A 9.9.9.9")
							resp.Answer = []dns.RR{rr}
							select {
							case done <- struct{}{}:
							default:
							}
							return resp, nil
						},
					}
				}

				e := &Engine{
					upstreams: upstreams,
					rules:     []config.DNSRule{{Upstream: "default"}},
					fallback:  fallbackName,
					cache: newCacheWithOptions(cacheOptions{
						algorithm:   algo,
						maxEntries:  16,
						negativeTTL: 60,
						stale:       staleOpts,
					}),
					workers: make(chan struct{}, 128),
				}

				req := new(dns.Msg).SetQuestion("keep.test.", dns.TypeA)
				key, _ := makeKey("default", req)
				seed := new(dns.Msg).SetReply(req)
				rr, _ := dns.NewRR("keep.test. 60 IN A 1.1.1.1")
				seed.Answer = []dns.RR{rr}
				e.cache.put(key, seed, time.Now().Add(-5*time.Minute))

				first := e.handle(req)
				if len(first.Answer) != 1 || first.Answer[0].(*dns.A).A.String() != "1.1.1.1" {
					t.Fatalf("expected stale answer 1.1.1.1, got %v", first)
				}

				select {
				case <-done:
				case <-time.After(2 * time.Second):
					t.Fatal("background refresh did not run")
				}
				// Wait for background refresh goroutine to finish.
				e.current().live.Wait()

				if got := e.CachedEntries(); got != 1 {
					t.Fatalf("expected stale entry to be preserved on %s, cached=%d", tc.name, got)
				}
				second := e.handle(req)
				if len(second.Answer) != 1 || second.Answer[0].(*dns.A).A.String() != "1.1.1.1" || second.Answer[0].Header().Ttl != 5 {
					t.Fatalf("expected preserved stale answer 1.1.1.1 TTL=5, got %v", second)
				}
				e.current().live.Wait()
			})
		}
	}
}
