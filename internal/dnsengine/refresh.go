package dnsengine

import (
	"context"
	"log/slog"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/monotime"
)

func (e *Engine) refreshAsync(g *queryGeneration, policy string, key cacheKey, up upstream.Upstream, fallbackName string, fallUp upstream.Upstream) {
	id := refreshKey{g, key}
	e.refreshMu.Lock()
	if _, busy := e.refreshing[id]; busy || len(e.refreshing) >= maxRefresh {
		e.refreshMu.Unlock()
		return
	}
	if e.refreshing == nil {
		e.refreshing = make(map[refreshKey]struct{})
	}
	e.refreshing[id] = struct{}{}
	e.refreshMu.Unlock()
	g.live.Go(func() {
		defer func() { e.refreshMu.Lock(); delete(e.refreshing, id); e.refreshMu.Unlock() }()
		req := new(dns.Msg)
		req.Id = dns.Id()
		req.SetQuestion(key.question.Name, key.question.Qtype)
		req.Question[0].Qclass = key.question.Qclass
		req.RecursionDesired = (key.flags & 1) != 0
		req.CheckingDisabled = (key.flags & 2) != 0
		req.AuthenticatedData = (key.flags & 4) != 0
		if (key.flags & 16) != 0 {
			opt := new(dns.OPT)
			opt.Hdr.Name = "."
			opt.Hdr.Rrtype = dns.TypeOPT
			opt.SetDo(true)
			req.Extra = []dns.RR{opt}
		}

		response, fallback, err := e.exchangeWithFallback(policy, up, fallbackName, fallUp, req)
		switch {
		case err != nil:
			e.logRefreshFailure("upstream_error")
		case response.Rcode == dns.RcodeServerFailure:
			e.logRefreshFailure("server_failure")
		case fallback:
			e.logRefreshFailure("fallback_answer")
		default:
			e.putCurrent(g, key, response)
		}
	})
}

func (e *Engine) logRefreshFailure(reason string) {
	if logging.Default.Enabled(context.Background(), slog.LevelDebug) && e.refreshLog.Touch(monotime.Tick(time.Now()), time.Second) {
		logging.Debugf("DNS 后台刷新未更新缓存 reason=%s", reason)
	}
}
