package dnsengine

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/systemdns"
)

type systemUpstream struct {
	mu        sync.Mutex
	servers   []systemdns.Server
	refreshed time.Time
	err       error
	listen    []netip.AddrPort
	dialer    net.Dialer
	timeout   time.Duration
	discover  func(context.Context) ([]systemdns.Server, error)
}

type systemSelection struct {
	*systemUpstream
	targets []netip.AddrPort
	err     error
}

func (s *systemUpstream) Address() string { return "system" }
func (s *systemUpstream) Close() error    { return nil }

// selectFor retains the last successful rules for cache reads during discovery
// failures. Each selection owns its address list and the error for this query.
func (s *systemUpstream) selectFor(ctx context.Context, name string) systemSelection {
	s.mu.Lock()
	defer s.mu.Unlock()
	selection := systemSelection{systemUpstream: s}
	if err := ctx.Err(); err != nil {
		selection.err = err
		return selection
	}
	if time.Since(s.refreshed) >= 3*time.Second {
		discover, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		servers, err := s.discover(discover)
		cancel()
		if ctx.Err() != nil {
			selection.err = ctx.Err()
			return selection
		}
		if err == nil {
			s.servers = servers
		}
		s.err, s.refreshed = err, time.Now()
	}
	selection.err = s.err
	targets := systemdns.Select(s.servers, name)
	result := targets[:0]
	for _, target := range targets {
		recursive := false
		for _, local := range s.listen {
			if local == target {
				recursive = true
				break
			}
		}
		if !recursive {
			result = append(result, target)
		}
	}
	selection.targets = result
	if len(result) == 0 && selection.err == nil {
		selection.err = errors.New("no usable system DNS upstream for this name")
	}
	return selection
}

func (s systemSelection) cacheKeyPolicy(base string) string {
	if len(s.targets) == 0 {
		return base
	}
	h := fnv.New64a()
	for _, target := range s.targets {
		_, _ = h.Write([]byte(target.String()))
		_, _ = h.Write([]byte{0})
	}
	return fmt.Sprintf("%s#%016x", base, h.Sum64())
}

func (s *systemUpstream) Exchange(q *dns.Msg) (*dns.Msg, error) {
	return s.ExchangeContext(context.Background(), q)
}

func (s *systemUpstream) ExchangeContext(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.selectFor(ctx, q.Question[0].Name).exchange(ctx, q)
}

func (s systemSelection) Exchange(q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	return s.exchange(ctx, q)
}

func (s systemSelection) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	if s.err != nil {
		return nil, s.err
	}
	var failures error
	for i, target := range s.targets {
		deadline, _ := ctx.Deadline()
		budget := time.Until(deadline) / time.Duration(len(s.targets)-i)
		if budget <= 0 {
			break
		}
		attempt, stop := context.WithTimeout(ctx, budget)
		udp := &dns.Client{Net: "udp", Dialer: &s.dialer, Timeout: budget}
		result, err := exchangeDNS(attempt, udp, q, target.String())
		if err == nil && result.Truncated {
			tcp := &dns.Client{Net: "tcp", Dialer: &s.dialer, Timeout: budget}
			result, err = exchangeDNS(attempt, tcp, q, target.String())
		}
		stop()
		if err == nil && result.Rcode != dns.RcodeServerFailure {
			return result, nil
		}
		failures = errors.Join(failures, err)
	}
	return nil, errors.Join(errors.New("system DNS upstreams did not answer"), failures, ctx.Err())
}
