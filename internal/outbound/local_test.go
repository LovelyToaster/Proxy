package outbound

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
)

func TestUpstreamCandidatesAddressClassification(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		question := q.Question[0]
		response := new(dns.Msg).SetReply(q)
		var values []string
		switch question.Qtype {
		case dns.TypeA:
			values = []string{"A 127.0.0.1", "A 127.0.0.1"}
			if question.Name == "mixed.invalid." {
				values = append(values, "A 192.0.2.1")
			}
		case dns.TypeAAAA:
			values = []string{"AAAA ::1", "AAAA ::ffff:127.0.0.1"}
		}
		for _, value := range values {
			record, _ := dns.NewRR(question.Name + " 60 IN " + value)
			response.Answer = append(response.Answer, record)
		}
		_ = w.WriteMsg(response)
	})}
	ready := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	<-ready
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", conn.LocalAddr().String())
	}}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	local := LocalAddresses{}
	check := func(host string, rejectMixed bool) {
		t.Helper()
		outbounds := map[string]config.Outbound{"up": {Type: "socks5", Address: host + ":1080"}}
		got, err := local.LocalUpstreams(ctx, resolver, outbounds, rejectMixed)
		if host == "mixed.invalid" && rejectMixed {
			if err == nil {
				t.Fatal("mixed local and remote candidates accepted")
			}
			return
		}
		if err != nil || len(got) != 1 {
			t.Fatalf("local upstreams = %v, %v", got, err)
		}
		addrs := got[0].Endpoints
		if len(addrs) != 2 || !slices.Contains(addrs, netip.MustParseAddrPort("127.0.0.1:1080")) || !slices.Contains(addrs, netip.MustParseAddrPort("[::1]:1080")) {
			t.Fatalf("local endpoints = %v, want one IPv4 and one IPv6 address", addrs)
		}
	}
	check("dual.invalid", true)
	check("mixed.invalid", false)
	check("mixed.invalid", true)
}
