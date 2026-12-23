package web

import (
	"runtime"
	"sync"
	"time"
)

type PerformanceData struct {
	StartedAt     time.Time `json:"started_at"`
	SampledAt     time.Time `json:"sampled_at"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	CPUPercent    *float64  `json:"cpu_percent"`
	CPUState      string    `json:"cpu_state"`
	RSSBytes      *uint64   `json:"rss_bytes"`
	HeapBytes     uint64    `json:"heap_bytes"`
	Goroutines    int       `json:"goroutines"`
}

type processSampler struct {
	mu         sync.Mutex
	started    time.Time
	processors int
	read       func() (*time.Duration, *uint64)
	last       PerformanceData
	lastCPU    *time.Duration
}

func (s *processSampler) sample(now time.Time) PerformanceData {
	s.mu.Lock()
	defer s.mu.Unlock()
	previous := s.last.SampledAt
	if !previous.IsZero() && !now.Before(previous) && now.Sub(previous) < time.Second {
		return s.last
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
	return data
}
