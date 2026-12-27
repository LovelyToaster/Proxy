package core

import (
	"context"
	"net/netip"
	"proxy.local/m0/internal/config"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestDrainConnectionsDeadline(t *testing.T) {
	for _, slow := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var workers sync.WaitGroup
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			workers.Go(func() {
				if slow {
					<-ctx.Done()
					time.Sleep(100 * time.Millisecond)
				} else {
					time.Sleep(time.Second)
				}
			})
			start := time.Now()
			drainConnections(&workers, cancel)
			want := time.Second
			if slow {
				want = 3100 * time.Millisecond
			}
			if elapsed := time.Since(start); elapsed != want || (ctx.Err() != nil) != slow {
				t.Fatalf("slow=%t elapsed=%v canceled=%v", slow, elapsed, ctx.Err())
			}
		})
	}
}

func TestRestartFieldBoundaries(t *testing.T) {
	base := config.Config{Web: config.Web{Enabled: true}}
	for _, tc := range []struct {
		want   restartRequired
		change func(*config.Config)
	}{
		{"web.enabled", func(c *config.Config) { c.Web.Enabled = false }},
		{"web.listen", func(c *config.Config) { c.Web.Listen = "127.0.0.1:8081" }},
		{"service.status_group", func(c *config.Config) { c.Service.StatusGroup = "test" }},
		{"capture", func(c *config.Config) { c.Capture.Mode = "off" }},
		{"listeners", func(c *config.Config) { c.Listeners = []config.Listener{{Network: "tcp"}} }},
		{"dns.enabled", func(c *config.Config) { c.DNS.Enabled = true }},
		{"dns.listen", func(c *config.Config) { c.DNS.Listen = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:5353")} }},
		{"stats.enabled", func(c *config.Config) { c.Stats.Enabled = new(false) }},
		{"stats.persist.enabled", func(c *config.Config) { c.Stats.Persist.Enabled = new(false) }},
		{"stats.persist.file", func(c *config.Config) { c.Stats.Persist.File = "other.dat" }},
		{"", func(c *config.Config) { c.Stats.Persist.SyncInterval = time.Minute; c.Service.Autostart = true }},
	} {
		next := base
		tc.change(&next)
		if got := restartField(base, next); got != tc.want {
			t.Errorf("got %q want %q", string(got), string(tc.want))
		}
	}
}
