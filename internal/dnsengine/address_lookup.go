package dnsengine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

type contextUpstream interface {
	ExchangeContext(context.Context, *dns.Msg) (*dns.Msg, error)
}

func lookupAddresses(ctx context.Context, network, host string, query func(context.Context, *dns.Msg) (*dns.Msg, error)) ([]netip.Addr, error) {
	families := []uint16{dns.TypeA, dns.TypeAAAA}
	switch network {
	case "ip4":
		families = families[:1]
	case "ip6":
		families = families[1:]
	}
	type result struct {
		addresses []netip.Addr
		err       error
	}
	var workers [2]chan result
	for i, family := range families {
		workers[i] = make(chan result, 1)
		go func(done chan<- result) {
			var r result
			defer func() { done <- r }()
			answer, err := query(ctx, new(dns.Msg).SetQuestion(dns.Fqdn(host), family))
			if err != nil {
				r.err = err
				return
			}
			switch answer.Rcode {
			case dns.RcodeNameError:
				return
			case dns.RcodeSuccess:
			default:
				r.err = fmt.Errorf("DNS response: %s", dns.RcodeToString[answer.Rcode])
				return
			}
			for _, rr := range answer.Answer {
				var ip net.IP
				switch record := rr.(type) {
				case *dns.A:
					if family == dns.TypeA {
						ip = record.A
					}
				case *dns.AAAA:
					if family == dns.TypeAAAA {
						ip = record.AAAA
					}
				}
				if addr, ok := netip.AddrFromSlice(ip); ok {
					r.addresses = append(r.addresses, addr.Unmap())
				}
			}
		}(workers[i])
	}
	var addresses []netip.Addr
	var failures error
	for i, family := range families {
		r := <-workers[i]
		addresses = append(addresses, r.addresses...)
		if r.err != nil {
			failures = errors.Join(failures, fmt.Errorf("%s %s: %w", host, dns.TypeToString[family], r.err))
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return nil, ctx.Err()
	}
	if len(addresses) > 0 {
		return addresses, nil
	}
	if failures != nil || ctx.Err() != nil {
		return nil, errors.Join(failures, ctx.Err())
	}
	return nil, &net.DNSError{Name: host, Err: "no addresses", IsNotFound: true}
}

func exchangeContext(ctx context.Context, up upstream.Upstream, query *dns.Msg) (*dns.Msg, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if server, ok := up.(contextUpstream); ok {
		response, err := server.ExchangeContext(ctx, query)
		return checkedResponse(query, response, err)
	}
	// The library transports have an upstream timeout and no context API.
	return exchange(up, query)
}

func attemptContext(ctx context.Context, candidates int) (context.Context, context.CancelFunc) {
	deadline, _ := ctx.Deadline()
	return context.WithTimeout(ctx, time.Until(deadline)/time.Duration(candidates))
}

func exchangeDNS(ctx context.Context, client *dns.Client, query *dns.Msg, target string) (*dns.Msg, error) {
	conn, err := client.DialContext(ctx, target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	answer, _, err := client.ExchangeWithConnContext(ctx, query, conn)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return answer, err
}
