package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"proxy.local/m0/internal/stats"
)

func TestProcessSampler(t *testing.T) {
	base := time.Now()
	cpu, rss, reads := 2*time.Second, uint64(4096), 0
	s := &processSampler{started: base, processors: 4, read: func() (*time.Duration, *uint64) {
		reads++
		cpu, rss := cpu, rss
		return &cpu, &rss
	}}
	initial := s.sample(base)
	if initial.CPUPercent != nil || initial.CPUState != "sampling" || *initial.RSSBytes != rss {
		t.Fatalf("initial: %+v", initial)
	}
	cpu += time.Second
	if cached := s.sample(base.Add(500 * time.Millisecond)); cached.SampledAt != initial.SampledAt || reads != 1 {
		t.Fatalf("duplicate read: %+v, reads=%d", cached, reads)
	}
	next := s.sample(base.Add(2 * time.Second))
	if next.CPUPercent == nil || *next.CPUPercent != 12.5 || next.UptimeSeconds != 2 {
		t.Fatalf("CPU calculation: %+v", next)
	}
	zero := s.sample(base.Add(4 * time.Second))
	if zero.CPUPercent == nil || *zero.CPUPercent != 0 {
		t.Fatalf("zero CPU: %+v", zero)
	}
	cpu = time.Second
	if rollback := s.sample(base.Add(6 * time.Second)); rollback.CPUPercent != nil {
		t.Fatalf("CPU clock rollback: %+v", rollback)
	}
	if wallRollback := s.sample(base.Add(5 * time.Second)); wallRollback.CPUPercent != nil || !wallRollback.SampledAt.Equal(base.Add(5*time.Second)) {
		t.Fatalf("wall clock rollback: %+v", wallRollback)
	}
	if gap := s.sample(base.Add(12 * time.Second)); gap.CPUPercent != nil {
		t.Fatalf("long gap: %+v", gap)
	}
	s.read = func() (*time.Duration, *uint64) { return nil, nil }
	if missing := s.sample(base.Add(14 * time.Second)); missing.CPUState != "unavailable" || missing.RSSBytes != nil {
		t.Fatalf("unavailable: %+v", missing)
	}
	if len(s.history) == 0 || len(s.history) > performanceMaxSamples {
		t.Fatalf("unexpected history length: %d", len(s.history))
	}
}

func TestProcessSamplerContinuousAndWindow(t *testing.T) {
	base := time.Now()
	cpu, rss := time.Second, uint64(8192)
	s := &processSampler{started: base, processors: 2, read: func() (*time.Duration, *uint64) {
		c, r := cpu, rss
		return &c, &r
	}}
	for i := range 160 {
		cpu += 200 * time.Millisecond
		data := s.sample(base.Add(time.Duration(i*2) * time.Second))
		if i == 159 && len(data.Samples) != performanceMaxSamples {
			t.Fatalf("expected bounded %d samples, got %d", performanceMaxSamples, len(data.Samples))
		}
	}

	bg := &processSampler{started: time.Now(), processors: 2, read: func() (*time.Duration, *uint64) {
		c, r := time.Second, uint64(4096)
		return &c, &r
	}}
	bg.start(20 * time.Millisecond)
	time.Sleep(60 * time.Millisecond)
	bg.stop()
	snap := bg.sample(time.Now().Add(2 * time.Second))
	if len(snap.Samples) < 2 {
		t.Fatalf("expected background sampling to record history, got %d", len(snap.Samples))
	}
}

func TestNativeProcessSample(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("no native process collector on this platform")
	}
	cpu, rss := readProcess()
	if cpu == nil || rss == nil || *rss == 0 || processCPUCount() < 1 {
		t.Fatalf("process measurements unavailable: CPU=%v RSS=%v", cpu, rss)
	}
}

func TestDiagnosticEndpoints(t *testing.T) {
	base := time.Now()
	mock := &mockProvider{
		diagnostics: ErrorsData{
			StartedAt: base, SampledAt: base, TCP: TCPErrors{LimitRejected: 1},
			UDP: UDPErrors{PendingLimit: 8192},
		},
		statsReport: stats.Report{
			Range:         stats.Range24H,
			StepSeconds:   3600,
			StartedAt:     base,
			SampledAt:     base,
			RetentionDays: 7,
			Summary: stats.Summary{
				TCP: stats.TCPSummary{Connections: 12, PeakActive: 3, MaxConnections: 1024},
			},
		},
	}
	server, err := New("127.0.0.1:0", mock, base)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	do := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	rec := do(http.MethodGet, "/api/errors")
	var data ErrorsData
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil || rec.Code != 200 ||
		data.TCP.LimitRejected != 1 || data.UDP.PendingLimit != 8192 || data.UDP.PendingBytes != 0 ||
		data.UDP.KernelDropped != nil || data.DNSEnabled || strings.Contains(rec.Body.String(), "active_conns") {
		t.Fatalf("errors data: %s (%v)", rec.Body, err)
	}
	rec = do(http.MethodGet, "/api/performance")
	var perf PerformanceData
	if err := json.Unmarshal(rec.Body.Bytes(), &perf); err != nil || rec.Code != 200 ||
		!perf.StartedAt.Equal(base) || perf.HeapBytes == 0 || perf.Goroutines == 0 || len(perf.Samples) == 0 || perf.Samples[0].HeapBytes == 0 {
		t.Fatalf("performance data: %s (%v)", rec.Body, err)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("performance response can be cached")
	}
	rec = do(http.MethodGet, "/api/stats?range=7d")
	var rep stats.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil || rec.Code != 200 || mock.lastRange != stats.Range7D || rep.Summary.TCP.Connections != 12 {
		t.Fatalf("stats data: code=%d range=%q body=%s (%v)", rec.Code, mock.lastRange, rec.Body, err)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("stats response can be cached")
	}
	if rec := do(http.MethodGet, "/api/stats?range=invalid"); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid stats range status=%d want 400", rec.Code)
	}
	for _, path := range []string{"/api/performance", "/api/errors", "/api/stats"} {
		if rec := do(http.MethodPost, path); rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s accepted POST: %d", path, rec.Code)
		}
	}
	mock.diagnosticErr = errors.New("unavailable")
	if rec := do(http.MethodGet, "/api/errors"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("errors response: %d", rec.Code)
	}
	mock.statsErr = errors.New("stats unavailable")
	if rec := do(http.MethodGet, "/api/stats"); rec.Code != http.StatusInternalServerError {
		t.Fatalf("stats error response: %d", rec.Code)
	}
}
