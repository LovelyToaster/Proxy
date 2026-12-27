package dnsengine

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"proxy.local/m0/internal/testnet"
)

func TestDualStackPartialBindCleanup(t *testing.T) {
	v6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer v6.Close()
	second := v6.LocalAddr().(*net.UDPAddr).AddrPort()
	probe, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(second))
	if err != nil {
		t.Fatal(err)
	}
	probe.Close()
	e := newTestEngine(&mockUpstream{}, staleOptions{})
	defer e.Close()
	_, err = testnet.StartTCPUDP(netip.MustParseAddr("127.0.0.1"), func(first netip.AddrPort) error {
		e.listen = []netip.AddrPort{first, second}
		servers, bindErr := e.Start()
		if bindErr == nil {
			servers.Close()
			t.Fatal("conflicting IPv6 UDP accepted")
		}
		op, ok := bindErr.(*net.OpError)
		if !ok || op.Addr == nil || op.Addr.String() != second.String() || op.Net != "udp" {
			return bindErr
		}
		v6.Close()
		servers, err := e.Start()
		if err != nil {
			t.Fatalf("failed to reuse both listeners: %v", err)
		}
		servers.Close()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTruncatedReplyPreservesCachedAnswer(t *testing.T) {
	calls := 0
	e := newTestEngine(&mockUpstream{fn: func(q *dns.Msg) (*dns.Msg, error) {
		calls++
		r := new(dns.Msg).SetReply(q)
		for i := range 60 {
			r.Answer = append(r.Answer, generationReply(q, byte(i+1)).Answer[0])
		}
		return r, nil
	}}, staleOptions{})
	defer e.Close()
	q := new(dns.Msg).SetQuestion("truncation.test.", dns.TypeA)
	first := e.handle(q.Copy())
	truncate(q, first)
	if !first.Truncated || first.Len() > dns.MinMsgSize {
		t.Fatalf("UDP TC=%t len=%d", first.Truncated, first.Len())
	}
	full := e.handle(q.Copy())
	if full.Truncated || len(full.Answer) != 60 || calls != 1 || e.CachedEntries() != 1 {
		t.Fatalf("answers=%d calls=%d cached=%d", len(full.Answer), calls, e.CachedEntries())
	}
}

func TestFlushShutdownDiskOrdering(t *testing.T) {
	for _, flushFirst := range []bool{false, true} {
		e := newTestEngine(&mockUpstream{}, staleOptions{})
		file := filepath.Join(t.TempDir(), "cache.dat")
		e.cachePersist.File = file
		q := new(dns.Msg).SetQuestion("flush.test.", dns.TypeA)
		k, _ := makeKey("default", q)
		e.cache.put(k, generationReply(q, 4), time.Now())
		e.savePersist()
		if e.CachedEntries() != 1 {
			t.Fatal("missing seed")
		}
		if flushFirst {
			if err := e.Flush(); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.Close(); err != nil {
			t.Fatal(err)
		}
		if !flushFirst && e.Flush() == nil {
			t.Fatal("flush after shutdown accepted")
		}
		rows, err := loadFromFile(file, time.Now(), staleOptions{})
		want := 1
		if flushFirst {
			want = 0
		}
		if err != nil || len(rows) != want || e.CachedEntries() != want {
			t.Fatalf("flushFirst=%t disk=%d memory=%d err=%v", flushFirst, len(rows), e.CachedEntries(), err)
		}
	}
}

func TestLatencyDenominators(t *testing.T) {
	e := newTestEngine(&mockUpstream{}, staleOptions{})
	defer e.Close()
	for i, kind := range []queryOutcome{outcomeFresh, outcomeStale, outcomeUpstream, outcomeFailure} {
		for range i + 1 {
			e.recordLatency(kind, time.Duration(i+1)*time.Millisecond)
		}
	}
	if got := e.Status().Latency; got != (LatencyStats{FreshMs: 1, StaleMs: 2, UpstreamMs: 3, FailureMs: 4, OverallMs: 3}) {
		t.Fatal(got)
	}
}
