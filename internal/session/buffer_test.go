package session

import (
	"net/netip"
	"testing"

	"proxy.local/m0/internal/config"
)

func TestSendBudget(t *testing.T) {
	for _, kind := range []string{"direct", "socks5"} {
		m := NewUDP(func(netip.AddrPort) (Route, error) { return Route{Outbound: config.Outbound{Type: kind}}, nil })
		q := make(chan udpPacket, queueSize)
		peer := netip.MustParseAddrPort("127.0.0.1:1234")
		m.directSessions[directKey{peer: peer}] = &association{packets: q}
		m.sessions[flow{peer: peer, target: peer}] = &association{packets: q}
		for _, n := range []int{0, 1, 64, 65, 1200, 1281, 1536, 4096, 65535} {
			m.submit(nil, peer, peer, make([]byte, n))
			if len(q) != 1 {
				t.Fatal("not queued")
			}
			p := <-q
			if p.buf.Len() != n || p.buf.ClassSize() < n || m.Stats().PendingBytes != int64(p.buf.ClassSize()) {
				t.Fatal(n)
			}
			m.release(p)
			if m.pendingBytes.Load() != 0 {
				t.Fatal("leaked budget")
			}
		}
		for range queueSize {
			m.submit(nil, peer, peer, make([]byte, 64))
		}
		m.submit(nil, peer, peer, make([]byte, 64))
		if len(q) != queueSize || m.pendingBytes.Load() != queueSize*64 || m.Stats().Dropped != 1 || m.Stats().Drops.QueueFull != 1 {
			t.Fatal("full queue accounting")
		}
		for len(q) > 0 {
			m.release(<-q)
		}
		m.pendingBytes.Store(maxPendingBytes - 63)
		m.submit(nil, peer, peer, nil)
		if s := m.Stats(); s.BudgetDropped != 1 || s.Dropped != 2 || s.PendingBytes != maxPendingBytes-63 || len(q) != 0 {
			t.Fatal(s)
		}
		m.Close()
	}
}
