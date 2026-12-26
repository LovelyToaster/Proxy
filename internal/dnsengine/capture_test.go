package dnsengine

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/packetbuf"
)

func TestUDPTokenDNSRejectionReleases(t *testing.T) {
	engine := &Engine{workers: make(chan struct{}, 1)}
	var released atomic.Int32
	send := func([]byte) error { t.Error("invalid or rejected query was sent"); return nil }
	release := func() { released.Add(1) }
	engine.SubmitPacket(make([]byte, 4097), send, release)
	engine.workers <- struct{}{}
	engine.SubmitPacket([]byte{1, 2, 3}, send, release)
	<-engine.workers
	engine.SubmitPacket([]byte{1, 2, 3}, send, release)
	engine.packets.Wait()
	if n := released.Load(); n != 3 {
		t.Fatalf("rejected DNS requests released %d of 3 tokens", n)
	}
}

func TestUDPTokenDNSReplyAndCallerBufferRelease(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	started := make(chan struct{})
	server := &dns.Server{
		PacketConn:        upstream,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			ans := new(dns.Msg).SetReply(q)
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 192.0.2.77")
			ans.Answer = []dns.RR{rr}
			_ = w.WriteMsg(ans)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	<-started
	defer server.Shutdown()

	engine, err := New(config.DNS{
		Enabled: true,
		Timeout: time.Second,
		Upstreams: map[string]config.DNSUpstream{
			"u": {Type: "udp", Address: upstream.LocalAddr().String()},
		},
		Rules: []config.DNSRule{{Upstream: "u"}},
	}, net.Dialer{})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func(raw []byte) {
			puts.Add(1)
			for i := range raw {
				raw[i] = 0xEE
			}
		},
	)
	defer restore()

	q := new(dns.Msg)
	q.SetQuestion("handoff.test.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}

	pkt := packetbuf.Copy(wire)
	gotAnswer := make(chan []byte, 1)
	var released atomic.Int32
	engine.SubmitPacket(pkt.Bytes(), func(answer []byte) error {
		if released.Load() != 0 {
			t.Error("released DNS token before async reply")
		}
		gotAnswer <- append([]byte(nil), answer...)
		return nil
	}, func() { released.Add(1) })
	// Immediately release and poison the caller buffer as soon as SubmitPacket returns.
	pkt.Release()
	engine.packets.Wait()
	if released.Load() != 1 {
		t.Fatalf("DNS token released %d times", released.Load())
	}

	select {
	case respWire := <-gotAnswer:
		resp := new(dns.Msg)
		if err := resp.Unpack(respWire); err != nil {
			t.Fatalf("unpack answer: %v", err)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("unexpected answer count: %d", len(resp.Answer))
		}
		if a, ok := resp.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.77" {
			t.Fatalf("unexpected A record: %v", resp.Answer[0])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async DNS answer")
	}

	if gets.Load() != puts.Load() {
		t.Fatalf("buffer leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}
