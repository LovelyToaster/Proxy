package dnsengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"proxy.local/m0/internal/selfsocket"
)

type plainUpstream struct {
	host     string
	port     int
	network  string
	timeout  time.Duration
	resolver upstream.Resolver
}

func (p *plainUpstream) Address() string { return net.JoinHostPort(p.host, strconv.Itoa(p.port)) }
func (p *plainUpstream) Close() error    { return nil }
func (p *plainUpstream) Exchange(query *dns.Msg) (*dns.Msg, error) {
	return p.ExchangeContext(context.Background(), query)
}

func (p *plainUpstream) ExchangeContext(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(p.host); err == nil {
		addresses = []netip.Addr{ip}
	} else {
		var err error
		lookup, stop := attemptContext(ctx, 2)
		addresses, err = p.resolver.LookupNetIP(lookup, "ip", p.host)
		stop()
		if err != nil {
			return nil, err
		}
	}
	var failures error
	for i, ip := range addresses {
		if ctx.Err() != nil {
			break
		}
		attempt, stop := attemptContext(ctx, len(addresses)-i)
		d := selfsocket.Dialer(net.Dialer{})
		client := &dns.Client{Net: p.network, Timeout: p.timeout, Dialer: &d}
		target := net.JoinHostPort(ip.String(), strconv.Itoa(p.port))
		answer, err := exchangeDNS(attempt, client, query, target)
		if err == nil && answer.Truncated && p.network == "udp" {
			client.Net = "tcp"
			answer, err = exchangeDNS(attempt, client, query, target)
		}
		stop()
		if err == nil {
			return answer, nil
		}
		failures = errors.Join(failures, err)
	}
	return nil, errors.Join(fmt.Errorf("DNS upstream %s failed", p.Address()), failures, ctx.Err())
}

type plainResolver struct{ server *plainUpstream }

func (r *plainResolver) Close() error { return nil }
func (r *plainResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, r.server.timeout)
	defer cancel()
	return lookupAddresses(ctx, network, host, func(ctx context.Context, query *dns.Msg) (*dns.Msg, error) {
		return exchangeContext(ctx, r.server, query)
	})
}

func bootstrapResolver(address netip.AddrPort, timeout time.Duration) *plainResolver {
	return &plainResolver{server: &plainUpstream{host: address.Addr().String(), port: int(address.Port()), network: "udp", timeout: timeout}}
}
