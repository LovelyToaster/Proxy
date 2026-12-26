package web

import (
	"runtime"
	"sync"
	"time"
)

const (
	performanceSampleInterval = 2 * time.Second
	performanceHistoryWindow  = 5 * time.Minute
	performanceMaxSamples     = 150
)

type PerformanceSample struct {
	SampledAt  time.Time `json:"sampled_at"`
	CPUPercent *float64  `json:"cpu_percent"`
	RSSBytes   *uint64   `json:"rss_bytes"`
	HeapBytes  uint64    `json:"heap_bytes"`
}

type PerformanceData struct {
	StartedAt     time.Time           `json:"started_at"`
	SampledAt     time.Time           `json:"sampled_at"`
	UptimeSeconds int64               `json:"uptime_seconds"`
	CPUPercent    *float64            `json:"cpu_percent"`
	CPUState      string              `json:"cpu_state"`
	RSSBytes      *uint64             `json:"rss_bytes"`
	HeapBytes     uint64              `json:"heap_bytes"`
	Goroutines    int                 `json:"goroutines"`
	Samples       []PerformanceSample `json:"samples,omitempty"`
}

type processSampler struct {
	mu         sync.Mutex
	started    time.Time
	processors int
	read       func() (*time.Duration, *uint64)
	last       PerformanceData
	lastCPU    *time.Duration
	history    []PerformanceSample
	stopOnce   sync.Once
	stopCh     chan struct{}
	doneCh     chan struct{}
}

func (s *processSampler) start(interval time.Duration) {
	if interval <= 0 {
		interval = performanceSampleInterval
	}
	s.mu.Lock()
	if s.stopCh != nil {
		s.mu.Unlock()
		return
	}
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	stopCh, doneCh := s.stopCh, s.doneCh
	s.mu.Unlock()

	s.sample(time.Now())
	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				s.sample(now)
			}
		}
	}()
}

func (s *processSampler) stop() {
	s.mu.Lock()
	stopCh, doneCh := s.stopCh, s.doneCh
	s.mu.Unlock()
	if stopCh == nil {
		return
	}
	s.stopOnce.Do(func() { close(stopCh) })
	<-doneCh
}

func (s *processSampler) sample(now time.Time) PerformanceData {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.last.SampledAt
	if !previous.IsZero() && !now.Before(previous) && now.Sub(previous) < time.Second {
		return s.withHistoryLocked(s.last)
	}
	cpu, rss := s.read()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	data := PerformanceData{
		StartedAt: s.started, SampledAt: now, UptimeSeconds: max(0, int64(now.Sub(s.started)/time.Second)),
		CPUState: "unavailable", RSSBytes: rss, HeapBytes: mem.HeapAlloc, Goroutines: runtime.NumGoroutine(),
	}
	if cpu != nil && s.processors > 0 {
		data.CPUState = "sampling"
		if s.lastCPU != nil && now.After(previous) && *cpu >= *s.lastCPU && now.Sub(previous) <= 5*time.Second {
			percent := min(100, 100*float64(*cpu-*s.lastCPU)/float64(now.Sub(previous))/float64(s.processors))
			data.CPUPercent, data.CPUState = &percent, "available"
		}
	}
	s.last, s.lastCPU = data, cpu
	s.appendHistoryLocked(PerformanceSample{SampledAt: now, CPUPercent: data.CPUPercent, RSSBytes: data.RSSBytes, HeapBytes: data.HeapBytes})
	return s.withHistoryLocked(data)
}

func (s *processSampler) appendHistoryLocked(point PerformanceSample) {
	if n := len(s.history); n > 0 && !point.SampledAt.After(s.history[n-1].SampledAt) {
		if point.SampledAt.Before(s.history[n-1].SampledAt) {
			s.history = s.history[:0]
		} else {
			return
		}
	}
	s.history = append(s.history, point)
	cutoff := point.SampledAt.Add(-performanceHistoryWindow)
	keep := 0
	for keep < len(s.history) && s.history[keep].SampledAt.Before(cutoff) {
		keep++
	}
	if len(s.history)-keep > performanceMaxSamples {
		keep = len(s.history) - performanceMaxSamples
	}
	if keep > 0 {
		copy(s.history, s.history[keep:])
		s.history = s.history[:len(s.history)-keep]
	}
}

func (s *processSampler) withHistoryLocked(data PerformanceData) PerformanceData {
	if len(s.history) > 0 {
		data.Samples = make([]PerformanceSample, len(s.history))
		copy(data.Samples, s.history)
	}
	return data
}
