package session

import (
	"net/netip"
	"testing"

	"proxy.local/m0/internal/config"
)

// Keep the route lookup, packet copy and buffer return in the timed path.
// Pre-create the association so there is no socket or scheduler noise.
func BenchmarkUDPExistingSession(b *testing.B) {
	for _, kind := range []string{"direct", "socks5"} {
		b.Run(kind, func(b *testing.B) {
			m := NewUDP(func(netip.AddrPort) (Route, error) { return Route{Outbound: config.Outbound{Type: kind}}, nil })
			defer m.Close()
			peer := netip.MustParseAddrPort("127.0.0.1:1234")
			q := make(chan udpPacket, queueSize)
			m.directSessions[directKey{peer: peer}] = &association{packets: q}
			m.sessions[flow{peer: peer, target: peer}] = &association{packets: q}
			payload := make([]byte, 1200)
			b.ReportAllocs()
			for b.Loop() {
				m.submit(nil, peer, peer, payload)
				if len(q) != 1 {
					b.Fatal("missing packet")
				}
				m.release(<-q)
			}
			if m.pendingBytes.Load() != 0 || m.budgetDropped.Load() != 0 || m.queueFull.Load() != 0 {
				b.Fatal("queue accounting")
			}
		})
	}
}
