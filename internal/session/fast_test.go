package session

import (
	"fmt"
	"net/netip"
	"testing"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/packetbuf"
	"proxy.local/m0/internal/routing"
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

func BenchmarkUDPSubmitDequeue(b *testing.B) {
	for _, ruleCount := range []int{4, 64} {
		rules := make([]config.Rule, 0, ruleCount)
		for i := range ruleCount - 1 {
			rules = append(rules, config.Rule{
				Network:  "udp",
				CIDR:     netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24),
				Outbound: "proxy",
			})
		}
		rules = append(rules, config.Rule{
			Network:  "udp",
			CIDR:     netip.MustParsePrefix("198.18.0.0/16"),
			Outbound: "direct",
		})
		table, err := routing.Open(config.Routing{Rules: rules})
		if err != nil {
			b.Fatal(err)
		}
		outbounds := map[string]config.Outbound{
			"direct": {Type: "direct"},
			"proxy":  {Type: "socks5", Address: "127.0.0.1:1080", UDP: true},
		}
		for _, targetCount := range []int{1, 128} {
			targets := make([]netip.AddrPort, targetCount)
			for i := range targetCount {
				targets[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 0, 1}), uint16(10000+i))
			}
			b.Run(fmt.Sprintf("rules=%d/targets=%d", ruleCount, targetCount), func(b *testing.B) {
				m := NewUDP(func(target netip.AddrPort) (Route, error) {
					name, err := table.Select(target, "udp")
					if err != nil {
						return Route{}, err
					}
					return Route{Selected: name, Name: name, Outbound: outbounds[name]}, nil
				})
				defer m.Close()
				peer := netip.MustParseAddrPort("127.0.0.1:1234")
				q := make(chan udpPacket, queueSize)
				m.directSessions[directKey{peer: peer, outbound: "direct"}] = &association{packets: q, outbound: "direct"}
				payload := make([]byte, 1200)
				b.ReportAllocs()
				i := 0
				for b.Loop() {
					t := targets[i%len(targets)]
					i++
					m.submit(nil, peer, t, payload)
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
		table.Close()
	}
}

func BenchmarkUDPOwnedHandoff(b *testing.B) {
	peer := netip.MustParseAddrPort("127.0.0.1:1234")
	target := netip.MustParseAddrPort("198.18.0.1:443")
	payload := make([]byte, 1200)
	route := &Route{Selected: "direct", Name: "direct", Outbound: config.Outbound{Type: "direct"}}
	lookup := staticLookup{route: route}

	b.Run("copy-ReadPacket", func(b *testing.B) {
		m := NewUDPWithLookup(func() RouteLookup { return lookup })
		defer m.Close()
		q := make(chan udpPacket, queueSize)
		m.directSessions[directKey{peer: peer, outbound: "direct"}] = &association{packets: q, outbound: "direct"}
		b.ReportAllocs()
		for b.Loop() {
			// Simulate capture-side graded buffer -> ReadPacket copy into user slice -> submit copy into send pool.
			captured := packetbuf.Copy(payload)
			var scratch [1500]byte
			n := copy(scratch[:], captured.Bytes())
			captured.Release()
			m.submitWithLookup(lookup, nil, peer, target, scratch[:n])
			m.release(<-q)
		}
		if m.pendingBytes.Load() != 0 {
			b.Fatal("pendingBytes != 0")
		}
	})

	b.Run("owned-handoff", func(b *testing.B) {
		m := NewUDPWithLookup(func() RouteLookup { return lookup })
		defer m.Close()
		q := make(chan udpPacket, queueSize)
		m.directSessions[directKey{peer: peer, outbound: "direct"}] = &association{packets: q, outbound: "direct"}
		b.ReportAllocs()
		for b.Loop() {
			// Simulate capture-side graded buffer handed directly into session queue without extra copies.
			captured := packetbuf.Copy(payload)
			m.submitOwnedWithLookup(lookup, nil, peer, target, captured)
			m.release(<-q)
		}
		if m.pendingBytes.Load() != 0 {
			b.Fatal("pendingBytes != 0")
		}
	})
}

type staticLookup struct {
	route *Route
}

func (s staticLookup) Resolve(netip.AddrPort) (*Route, error) {
	return s.route, nil
}
