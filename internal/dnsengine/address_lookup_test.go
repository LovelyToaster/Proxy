package dnsengine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

func TestAddressLookupFamilies(t *testing.T) {
	for _, tc := range []struct {
		name, network      string
		a, aaaa            int
		want               string
		notFound, canceled bool
	}{
		{"IPv4 survives timeout", "ip", 0, -1, "192.0.2.4", false, false},
		{"IPv6 survives SERVFAIL", "ip", dns.RcodeServerFailure, 0, "2001:db8::6", false, false},
		{"both succeed in order", "ip", 0, 0, "192.0.2.4 2001:db8::6", false, false},
		{"empty", "ip", dns.RcodeNameError, -2, "", true, false},
		{"both fail", "ip", -1, dns.RcodeServerFailure, "", false, false},
		{"cancel", "ip", -1, -1, "", false, true},
		{"IPv4 only", "ip4", 0, -1, "192.0.2.4", false, false},
		{"IPv6 only", "ip6", -1, 0, "2001:db8::6", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if tc.canceled {
				cancel()
			}
			var mu sync.Mutex
			counts := map[uint16]int{}
			addresses, err := lookupAddresses(ctx, tc.network, "dual.test", func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
				family := q.Question[0].Qtype
				mu.Lock()
				counts[family]++
				mu.Unlock()
				rcode, record := tc.a, "dual.test. 60 IN A 192.0.2.4"
				if family == dns.TypeAAAA {
					rcode, record = tc.aaaa, "dual.test. 60 IN AAAA 2001:db8::6"
				}
				if rcode == -1 {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				answer := new(dns.Msg).SetRcode(q, max(0, rcode))
				if rcode == 0 {
					rr, _ := dns.NewRR(record)
					answer.Answer = []dns.RR{rr}
				}
				return answer, nil
			})
			got := ""
			for _, addr := range addresses {
				if got != "" {
					got += " "
				}
				got += addr.String()
			}
			if got != tc.want || (tc.want == "") != (err != nil) {
				t.Fatalf("addresses %q, error %v", got, err)
			}
			var dnsErr *net.DNSError
			if tc.notFound != (errors.As(err, &dnsErr) && dnsErr.IsNotFound) ||
				tc.canceled != errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected error: %v", err)
			}
			if (counts[dns.TypeA] == 1) != (tc.network != "ip6") ||
				(counts[dns.TypeAAAA] == 1) != (tc.network != "ip4") {
				t.Fatal(counts)
			}
		})
	}
}

type fixedDNSAddresses []netip.Addr

func (r fixedDNSAddresses) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr(r), nil
}

func TestPlainAddressBudget(t *testing.T) {
	first, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	port := first.LocalAddr().(*net.UDPAddr).Port
	second, err := net.ListenPacket("udp6", net.JoinHostPort("::1", strconv.Itoa(port)))
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	defer second.Close()
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn: second, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(new(dns.Msg).SetReply(q)) }),
	}
	served := make(chan error, 1)
	go func() { served <- server.ActivateAndServe() }()
	select {
	case <-started:
		defer server.Shutdown()
	case err := <-served:
		t.Fatal(err)
	}
	addresses := fixedDNSAddresses{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}
	p := &plainUpstream{host: "dual.test", port: port, network: "udp", timeout: 400 * time.Millisecond, resolver: addresses}
	q := new(dns.Msg).SetQuestion("answer.test.", dns.TypeA)
	if _, err := exchange(p, q); err != nil {
		t.Fatal(err)
	}
	p.resolver = fixedDNSAddresses{addresses[0], addresses[0]}
	start := time.Now()
	if _, err := p.Exchange(q); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("all addresses: %v", err)
	}
	if elapsed := time.Since(start); elapsed > p.timeout+200*time.Millisecond {
		t.Fatalf("budget exceeded: %v", elapsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	start = time.Now()
	if _, err := p.ExchangeContext(ctx, q); !errors.Is(err, context.Canceled) || time.Since(start) > 180*time.Millisecond {
		t.Fatalf("cancellation: %v in %v", err, time.Since(start))
	}
}

func TestInfrastructureLookupWithUnresponsiveFamily(t *testing.T) {
	listen, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listen.Close()
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn: listen, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			if q.Question[0].Qtype == dns.TypeAAAA {
				return
			}
			a := new(dns.Msg).SetReply(q)
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.4")
			a.Answer = []dns.RR{rr}
			_ = w.WriteMsg(a)
		}),
	}
	served := make(chan error, 1)
	go func() { served <- server.ActivateAndServe() }()
	select {
	case <-started:
		defer server.Shutdown()
	case err := <-served:
		t.Fatal(err)
	}
	r := &infrastructure{cfg: config.DNS{
		Timeout:   200 * time.Millisecond,
		Rules:     []config.DNSRule{{Upstream: "local"}},
		Upstreams: map[string]config.DNSUpstream{"local": {Type: "udp", Address: listen.LocalAddr().String()}},
	}}
	resolver := bootstrapResolver(listen.LocalAddr().(*net.UDPAddr).AddrPort(), 200*time.Millisecond)
	for _, lookup := range []func(context.Context, string, string) ([]netip.Addr, error){r.LookupNetIP, resolver.LookupNetIP} {
		addrs, err := lookup(context.Background(), "ip", "dual.test")
		if err != nil || len(addrs) != 1 || addrs[0].String() != "192.0.2.4" {
			t.Fatalf("lookup: %v, %v", addrs, err)
		}
	}
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if addrs, err := r.LookupNetIP(expired, "ip", "dual.test"); !errors.Is(err, context.DeadlineExceeded) || len(addrs) != 0 {
		t.Fatalf("expired lookup: %v, %v", addrs, err)
	}
}
