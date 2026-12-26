package dnsengine

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

func TestEngineLatencyEmptyAndRound(t *testing.T) {
	var nilEngine *Engine
	if nilEngine.Status().Latency != (LatencyStats{}) {
		t.Fatalf("expected zero latency on nil engine")
	}

	e := newTestEngine(&mockUpstream{}, staleOptions{})
	if got := e.Status().Latency; got != (LatencyStats{}) {
		t.Fatalf("expected zero latency before queries, got %+v", got)
	}

	if got := roundLatencyMs(0, 0); got != 0 {
		t.Fatalf("roundLatencyMs(0, 0) = %v, want 0", got)
	}
	// 42.56 µs => 0.0426 ms
	if got := roundLatencyMs(42560, 1); got != 0.0426 {
		t.Fatalf("roundLatencyMs(42560, 1) = %v, want 0.0426", got)
	}
}

func TestEngineLatencyCategoriesAndFallbackStale(t *testing.T) {
	var failNext bool
	mock := &mockUpstream{
		fn: func(req *dns.Msg) (*dns.Msg, error) {
			time.Sleep(15 * time.Millisecond)
			if failNext {
				return nil, errors.New("upstream timeout")
			}
			resp := new(dns.Msg).SetReply(req)
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 1.2.3.4", req.Question[0].Name))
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

	// 1. Upstream query
	reqFresh := new(dns.Msg).SetQuestion("fresh.latency.test.", dns.TypeA)
	resp := e.handle(reqFresh)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR, got %s", dns.RcodeToString[resp.Rcode])
	}

	// 2. Fresh cache hit
	resp = e.handle(reqFresh)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR on fresh hit, got %s", dns.RcodeToString[resp.Rcode])
	}

	// 3. Direct stale cache hit
	reqStale := new(dns.Msg).SetQuestion("stale.latency.test.", dns.TypeA)
	staleKey, _ := makeKey("default", reqStale)
	staleResp := new(dns.Msg).SetReply(reqStale)
	staleRR, _ := dns.NewRR("stale.latency.test. 10 IN A 5.6.7.8")
	staleResp.Answer = []dns.RR{staleRR}
	e.cache.put(staleKey, staleResp, time.Now().Add(-20*time.Second))

	resp = e.handle(reqStale)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected NOERROR on stale hit, got %s", dns.RcodeToString[resp.Rcode])
	}

	// 4. Upstream failure with stale fallback (stale beyond direct stale window? No, expired past fresh, wait:
	// put an entry that is stale AFTER miss? To trigger fallback stale on miss, cache entry isn't stale on initial check,
	// or simply test normal failure first, and test stale fallback race via direct miss path.)
	failNext = true
	reqFail := new(dns.Msg).SetQuestion("fail.latency.test.", dns.TypeA)
	resp = e.handle(reqFail)
	if resp.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL, got %s", dns.RcodeToString[resp.Rcode])
	}

	st := e.Status()
	if st.Latency.UpstreamMs < 10 {
		t.Fatalf("expected upstream latency >= 10ms, got %+v", st.Latency)
	}
	if st.Latency.FailureMs < 10 {
		t.Fatalf("expected failure latency >= 10ms, got %+v", st.Latency)
	}
	if st.Latency.FreshMs >= 10 || st.Latency.FreshMs < 0 {
		t.Fatalf("expected fast fresh latency < 10ms, got %+v", st.Latency)
	}
	if cnt, _ := e.latencyFresh.snapshot(); cnt != 1 {
		t.Fatalf("expected 1 fresh latency sample, got %d", cnt)
	}
	if st.Latency.StaleMs >= 10 || st.Latency.StaleMs < 0 {
		t.Fatalf("expected fast stale latency < 10ms, got %+v", st.Latency)
	}
	if cnt, _ := e.latencyStale.snapshot(); cnt != 1 {
		t.Fatalf("expected 1 stale latency sample, got %d", cnt)
	}
	if st.Latency.OverallMs <= 0 {
		t.Fatalf("expected positive overall latency, got %+v", st.Latency)
	}

	// Verify Replace preserves cumulative latency counters.
	next := newTestEngine(mock, staleOpts)
	e.Replace(next)
	afterReplace := e.Status()
	if afterReplace.Latency != st.Latency {
		t.Fatalf("expected Replace to preserve latency stats: got %+v want %+v", afterReplace.Latency, st.Latency)
	}
}

func TestEngineLatencyUpstreamFailureFallbackStaleCountsFailure(t *testing.T) {
	// Entry expires from fresh into stale during the upstream wait, so initial get is entryMiss
	// (e.g. stored 1s ago with TTL=1s? Wait: evaluate checks age < ttl; if ttl=1 and stored at now-980ms,
	// initial get is fresh if < 1s; to be miss on initial check and stale on second check isn't natural unless put happens concurrently).
	// Instead, verify the exact fallback path by inserting stale entry while upstream is blocked in flight.
	var e *Engine
	req := new(dns.Msg).SetQuestion("fallback-stale.test.", dns.TypeA)
	key, _ := makeKey("default", req)
	staleResp := new(dns.Msg).SetReply(req)
	staleRR, _ := dns.NewRR("fallback-stale.test. 10 IN A 9.9.9.9")
	staleResp.Answer = []dns.RR{staleRR}

	mock := &mockUpstream{
		fn: func(q *dns.Msg) (*dns.Msg, error) {
			e.cache.put(key, staleResp, time.Now().Add(-20*time.Second))
			time.Sleep(15 * time.Millisecond)
			return nil, errors.New("upstream error")
		},
	}
	staleOpts := staleOptions{enabled: true, staleTTL: 3600 * time.Second, serveTTL: 5}
	e = newTestEngine(mock, staleOpts)

	resp := e.handle(req)
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "9.9.9.9" {
		t.Fatalf("expected fallback stale answer 9.9.9.9, got %+v", resp)
	}
	st := e.Status()
	if st.StaleHits != 1 || st.Failures != 1 {
		t.Fatalf("expected StaleHits=1 Failures=1, got %+v", st)
	}
	if st.Latency.FailureMs < 10 {
		t.Fatalf("expected fallback stale upstream wait to be counted in FailureMs >= 10ms, got %+v", st.Latency)
	}
	if st.Latency.StaleMs != 0 {
		t.Fatalf("expected StaleMs to stay 0 when fallback stale is triggered by upstream failure, got %+v", st.Latency)
	}
}

func TestEngineSubmitPacketLatency(t *testing.T) {
	mock := &mockUpstream{
		fn: func(req *dns.Msg) (*dns.Msg, error) {
			time.Sleep(12 * time.Millisecond)
			resp := new(dns.Msg).SetReply(req)
			rr, _ := dns.NewRR(fmt.Sprintf("%s 60 IN A 2.3.4.5", req.Question[0].Name))
			resp.Answer = []dns.RR{rr}
			return resp, nil
		},
	}
	e := newTestEngine(mock, staleOptions{})
	e.rules = []config.DNSRule{{Upstream: "default"}}

	req := new(dns.Msg).SetQuestion("packet.latency.test.", dns.TypeA)
	wire, err := req.Pack()
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var sent int
	e.SubmitPacket(wire, func(b []byte) error {
		mu.Lock()
		sent++
		mu.Unlock()
		return nil
	}, nil)
	// Oversized packet failure
	e.SubmitPacket(make([]byte, 4097), func([]byte) error { return nil }, nil)
	// Invalid wire packet failure
	e.SubmitPacket([]byte{1, 2, 3}, func([]byte) error { return nil }, nil)
	// Send error failure
	e.SubmitPacket(wire, func([]byte) error { return errors.New("send failed") }, nil)

	e.packets.Wait()

	mu.Lock()
	gotSent := sent
	mu.Unlock()
	if gotSent != 1 {
		t.Fatalf("expected 1 successful sent packet, got %d", gotSent)
	}
	st := e.Status()
	if st.Queries != 4 || st.Failures != 3 {
		t.Fatalf("expected Queries=4 Failures=3, got %+v", st)
	}
	if st.Latency.UpstreamMs < 10 {
		t.Fatalf("expected UpstreamMs >= 10ms, got %+v", st.Latency)
	}
	if st.Latency.FailureMs <= 0 || st.Latency.OverallMs <= 0 {
		t.Fatalf("expected positive FailureMs and OverallMs, got %+v", st.Latency)
	}
	if cnt, _ := e.latencyFailure.snapshot(); cnt != 3 {
		t.Fatalf("expected 3 failure latency samples, got %d", cnt)
	}
	if cnt, _ := e.latencyUpstream.snapshot(); cnt != 1 {
		t.Fatalf("expected 1 upstream latency sample, got %d", cnt)
	}
	// Avoid unused import warning if upstream is referenced only via mockUpstream
	var _ upstream.Upstream = mock
}
