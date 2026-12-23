package dnsengine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/geosite"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/systemdns"
)

// Immutable policy snapshot. Dependency paths belong to each resolution, never
// a process-wide busy flag, so concurrent independent lookups cannot conflict.
type infrastructure struct {
	cfg       config.DNS
	outbounds map[string]config.Outbound
	matchers  map[string]*geosite.Matcher
	geoSiteID string
	dialer    net.Dialer
	path      []string
}

func (r *infrastructure) policy(name string) string {
	for _, rule := range r.cfg.Rules {
		if rule.Default() || rule.MatchDomain(name) || rule.GeoSite != "" && r.matchers[strings.ToUpper(rule.GeoSite)].Match(name) {
			return rule.Upstream
		}
	}
	return ""
}

func (r *infrastructure) child(name string) (*infrastructure, error) {
	for _, entry := range r.path {
		if entry == name {
			return nil, fmt.Errorf("DNS dependency cycle: %s", strings.Join(append(append([]string(nil), r.path...), name), " -> "))
		}
	}
	if len(r.path) >= 32 {
		return nil, fmt.Errorf("DNS dependency depth exceeded: %v", r.path)
	}
	next := *r
	next.path = append(append([]string(nil), r.path...), name)
	return &next, nil
}

func (r *infrastructure) build(name string, timeout time.Duration) (upstream.Upstream, func(), error) {
	next, err := r.child(name)
	if err != nil {
		return nil, nil, err
	}
	item, ok := r.cfg.Upstreams[name]
	if !ok {
		return nil, nil, fmt.Errorf("unknown DNS policy %q", name)
	}
	dialer := r.dialer
	dialer.Resolver = next.netResolver()
	if item.Type == "system" {
		// System server addresses are discovered as IP endpoints, not resolved names.
		return &systemUpstream{listen: r.cfg.Listen, timeout: timeout, dialer: dialer, discover: systemdns.Discover}, func() {}, nil
	}
	if item.Outbound != "" {
		result, err := newProxiedDoH(item, r.cfg.Listen, timeout, dialer, r.outbounds[item.Outbound], nil)
		if err != nil {
			return nil, nil, err
		}
		return result, func() { result.Close() }, nil
	}
	result, closers, err := buildUpstream(item, r.cfg.Listen, timeout, nil, next)
	if err != nil {
		return nil, nil, err
	}
	return result, func() { result.Close(); closeAll(closers) }, nil
}

func (r *infrastructure) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	// Preflight before any network work gives immediate, explicit cycle errors.
	if err := r.checkName(host); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	return lookupAddresses(ctx, network, host, func(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		deadline, _ := ctx.Deadline()
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, context.DeadlineExceeded
		}
		server, closeServer, err := r.build(r.policy(host), remaining)
		if err != nil {
			return nil, err
		}
		defer closeServer()
		return exchangeContext(ctx, server, query)
	})
}

// Go's resolver speaks length-framed DNS on a stream connection. Keep it in
// memory: no local listener, OS DNS fallback, or re-entry through capture.
func (r *infrastructure) netResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			stop := context.AfterFunc(ctx, func() { server.Close() })
			defer stop()
			ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
			defer cancel()
			deadline, _ := ctx.Deadline()
			server.SetDeadline(deadline)
			wire := &dns.Conn{Conn: server}
			query, err := wire.ReadMsg()
			if err != nil || len(query.Question) != 1 {
				return
			}
			// Preserve a DNS error response; static dependency validation reports the
			// detailed path before this transport bridge is needed.
			name := r.policy(query.Question[0].Name)
			answer := new(dns.Msg).SetRcode(query, dns.RcodeServerFailure)
			if err := r.checkName(query.Question[0].Name); err == nil {
				if remaining := time.Until(deadline); ctx.Err() == nil && remaining > 0 {
					if up, closeUp, err := r.build(name, remaining); err == nil {
						if response, err := exchangeContext(ctx, up, query); err == nil {
							answer = response
						}
						closeUp()
					}
				}
			} else {
				logging.Errorf("internal DNS resolution stopped: %v", err)
			}
			wire.WriteMsg(answer)
		}()
		return client, nil
	}}
}

func upstreamHost(item config.DNSUpstream) string {
	if item.Type == "system" || len(item.Bootstrap) > 0 {
		return ""
	}
	address := item.Address
	if !strings.Contains(address, "://") {
		address = "dns://" + address
	}
	parsed, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func (r *infrastructure) checkName(host string) error {
	if !needsDNS(host) {
		return nil
	}
	return r.checkUpstream(r.policy(host))
}

func needsDNS(host string) bool {
	if host == "" {
		return false
	}
	_, err := netip.ParseAddr(host)
	return err != nil
}

func (r *infrastructure) upstreamHosts(item config.DNSUpstream) [2]string {
	var proxyHost string
	if item.Outbound != "" {
		proxyHost, _, _ = net.SplitHostPort(r.outbounds[item.Outbound].Address)
	}
	return [2]string{upstreamHost(item), proxyHost}
}

func (r *infrastructure) checkUpstream(name string) error {
	next, err := r.child(name)
	if err != nil {
		return err
	}
	item, ok := r.cfg.Upstreams[name]
	if !ok {
		return fmt.Errorf("unknown DNS policy %q", name)
	}
	for _, host := range r.upstreamHosts(item) {
		if err := next.checkName(host); err != nil {
			return err
		}
	}
	return nil
}
