package dnsengine

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"proxy.local/m0/internal/geosite"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/monotime"
)

func (e *Engine) policy(name string) string {
	norm := geosite.Normalize(name)
	if len(e.compiled) > 0 {
		for _, c := range e.compiled {
			if c.rule.Default() || c.rule.MatchDomain(norm) || (c.matcher != nil && c.matcher.MatchNormalized(norm)) {
				return c.rule.Upstream
			}
		}
		return ""
	}
	for _, rule := range e.rules {
		if rule.Default() || rule.MatchDomain(norm) || (rule.GeoSite != "" && e.matchers[strings.ToUpper(rule.GeoSite)].MatchNormalized(norm)) {
			return rule.Upstream
		}
	}
	return ""
}

func (e *Engine) ServeDNS(w dns.ResponseWriter, query *dns.Msg) {
	response := e.handle(query)
	if w.LocalAddr().Network() == "udp" {
		truncate(query, response)
	}
	w.WriteMsg(response)
}

func (e *Engine) handle(query *dns.Msg) *dns.Msg {
	start := time.Now()
	e.queries.Add(1)
	select {
	case e.workers <- struct{}{}:
		defer func() { <-e.workers }()
	default:
		e.failed.Add(1)
		e.recordLatency(outcomeFailure, time.Since(start))
		return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
	}
	resp, outcome := e.answer(query)
	e.recordLatency(outcome, time.Since(start))
	return resp
}

func truncate(query, response *dns.Msg) {
	size := dns.MinMsgSize
	if opt := query.IsEdns0(); opt != nil {
		size = max(size, min(4096, int(opt.UDPSize())))
	}
	response.Truncate(size)
}

type missResult struct {
	response *dns.Msg
	err      error
}

func (e *Engine) exchangeWithFallback(policy string, up upstream.Upstream, fallbackName string, fallUp upstream.Upstream, query *dns.Msg) (*dns.Msg, bool, error) {
	start := time.Now()
	response, err := exchange(up, query)
	failed := err != nil || response.Rcode == dns.RcodeServerFailure
	e.recordUpstream(policy, time.Since(start), failed)
	fallback := fallbackName != "" && fallbackName != policy && fallUp != nil && failed
	if fallback {
		e.fallbacks.Add(1)
		fStart := time.Now()
		response, err = exchange(fallUp, query)
		fFailed := err != nil || response.Rcode == dns.RcodeServerFailure
		e.recordUpstream(fallbackName, time.Since(fStart), fFailed)
	}
	return response, fallback, err
}

func (e *Engine) answer(query *dns.Msg) (*dns.Msg, queryOutcome) {
	return e.answerFor(query, nil)
}

func (e *Engine) answerFor(query *dns.Msg, expected *queryGeneration) (*dns.Msg, queryOutcome) {
	g := expected
	if g == nil {
		g = e.current()
	}
	resp, outcome := e.answerCore(query, expected)
	if e.fallbackMap != nil && resp != nil && resp.Rcode == dns.RcodeSuccess && len(query.Question) == 1 {
		e.policyMu.RLock()
		if g == e.current() {
			e.fallbackMap.record(query.Question[0].Name, resp.Answer, time.Now())
		}
		e.policyMu.RUnlock()
	}
	return resp, outcome
}

func (e *Engine) answerCore(query *dns.Msg, expected *queryGeneration) (*dns.Msg, queryOutcome) {
	if query.Opcode != dns.OpcodeQuery {
		return new(dns.Msg).SetRcode(query, dns.RcodeNotImplemented), outcomeUpstream
	}
	if len(query.Question) != 1 {
		return new(dns.Msg).SetRcode(query, dns.RcodeFormatError), outcomeUpstream
	}
	question := query.Question[0]
	if question.Qtype == dns.TypeAXFR || question.Qtype == dns.TypeIXFR {
		return new(dns.Msg).SetRcode(query, dns.RcodeRefused), outcomeUpstream
	}
	e.policyMu.RLock()
	if e.closed {
		e.policyMu.RUnlock()
		return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure), outcomeFailure
	}
	g := e.current()
	if expected != nil && expected != g {
		e.policyMu.RUnlock()
		return nil, outcomeFailure
	}
	g.live.Add(1)
	defer g.live.Done()
	policy := e.policy(question.Name)
	up := e.upstreams[policy]
	fallbackName := e.fallback
	var fallUp upstream.Upstream
	if fallbackName != "" && fallbackName != policy {
		fallUp = e.upstreams[fallbackName]
	}
	cache := e.cache
	e.policyMu.RUnlock()

	cachePolicy := policy
	canReadCache, canRefresh := true, true
	if sysUp, dynamic := up.(*systemUpstream); dynamic {
		selected := sysUp.selectFor(context.Background(), question.Name)
		cachePolicy = selected.cacheKeyPolicy(policy)
		canReadCache = len(selected.targets) != 0
		canRefresh = selected.err == nil
		up = selected
	}
	key, cacheable := makeKey(cachePolicy, query)
	if !cacheable {
		e.uncacheableQueries.Add(1)
	}
	if cacheable && canReadCache && cache.capacity() > 0 {
		found, state := cache.get(key, query, time.Now())
		if state == entryFresh {
			e.hits.Add(1)
			if logging.Default.Enabled(context.Background(), slog.LevelDebug) {
				logging.Debugf("DNS cache hit %s type=%s policy=%s", question.Name, dns.TypeToString[question.Qtype], policy)
			}
			return found, outcomeFresh
		}
		if state == entryStale {
			e.hits.Add(1)
			e.staleHits.Add(1)
			if logging.Default.Enabled(context.Background(), slog.LevelDebug) {
				logging.Debugf("DNS stale hit %s type=%s policy=%s", question.Name, dns.TypeToString[question.Qtype], policy)
			}
			if canRefresh {
				e.refreshAsync(g, policy, key, up, fallbackName, fallUp)
			}
			return found, outcomeStale
		}
		fetch := func() missResult {
			response, fallback, err := e.exchangeWithFallback(policy, up, fallbackName, fallUp, query)
			if err == nil && response.Rcode != dns.RcodeServerFailure && !fallback {
				e.putCurrent(g, key, response)
			}
			if err == nil && logging.Default.Enabled(context.Background(), slog.LevelDebug) {
				logging.Debugf("DNS resolved %s type=%s policy=%s fallback=%v rcode=%s", question.Name, dns.TypeToString[question.Qtype], policy, fallback, dns.RcodeToString[response.Rcode])
			}
			return missResult{response: response, err: err}
		}
		var res missResult
		if !canRefresh || hasDNSCookie(query) {
			res = fetch()
		} else {
			v, _, shared := g.miss.Do(key.string(), func() (any, error) { return fetch(), nil })
			res = v.(missResult)
			if shared && logging.Default.Enabled(context.Background(), slog.LevelDebug) && e.missLog.Touch(monotime.Tick(time.Now()), time.Second) {
				logging.Debugf("DNS 并发未命中共用上游响应")
			}
		}
		if res.err != nil {
			e.failed.Add(1)
			logging.Warnf("DNS upstream %s: %v", policy, res.err)
			if staleMsg, state := cache.get(key, query, time.Now()); state == entryStale {
				e.staleHits.Add(1)
				return staleMsg, outcomeFailure
			}
			return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure), outcomeFailure
		}
		outcome := outcomeUpstream
		if res.response.Rcode == dns.RcodeServerFailure {
			e.failed.Add(1)
			outcome = outcomeFailure
			if staleMsg, state := cache.get(key, query, time.Now()); state == entryStale {
				e.staleHits.Add(1)
				return staleMsg, outcomeFailure
			}
		}
		out := res.response.Copy()
		out.Id = query.Id
		out.Question = append(out.Question[:0], query.Question...)
		return out, outcome
	}

	response, fallback, err := e.exchangeWithFallback(policy, up, fallbackName, fallUp, query)
	if err != nil {
		e.failed.Add(1)
		logging.Warnf("DNS upstream %s: %v", policy, err)
		return new(dns.Msg).SetRcode(query, dns.RcodeServerFailure), outcomeFailure
	}
	if logging.Default.Enabled(context.Background(), slog.LevelDebug) {
		logging.Debugf("DNS resolved %s type=%s policy=%s fallback=%v rcode=%s", question.Name, dns.TypeToString[question.Qtype], policy, fallback, dns.RcodeToString[response.Rcode])
	}
	outcome := outcomeUpstream
	if response.Rcode == dns.RcodeServerFailure {
		e.failed.Add(1)
		outcome = outcomeFailure
	}
	response.Id = query.Id
	response.Question = append(response.Question[:0], query.Question...)
	return response, outcome
}

func exchange(up upstream.Upstream, query *dns.Msg) (*dns.Msg, error) {
	if up == nil {
		return nil, errors.New("no DNS upstream selected")
	}
	response, err := up.Exchange(query)
	return checkedResponse(query, response, err)
}

func checkedResponse(query, response *dns.Msg, err error) (*dns.Msg, error) {
	if err != nil {
		return nil, err
	}
	if response == nil || !response.Response || response.Opcode != query.Opcode || len(response.Question) != 1 {
		return nil, errors.New("invalid DNS upstream response")
	}
	actual, expected := response.Question[0], query.Question[0]
	if actual.Qclass != expected.Qclass || actual.Qtype != expected.Qtype || !strings.EqualFold(actual.Name, expected.Name) {
		return nil, errors.New("DNS upstream question mismatch")
	}
	return response, nil
}
