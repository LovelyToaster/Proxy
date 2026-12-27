package core

import (
	"net/netip"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/logging"
)

func (s *state) interceptDNS(listener *capture.PacketListener) func([]byte, netip.AddrPort, netip.AddrPort) bool {
	if s.dns == nil || !listener.Transparent {
		return nil
	}
	return func(packet []byte, peer, target netip.AddrPort) bool {
		if target.Port() != 53 {
			return false
		}
		flow, err := listener.BindUDP(peer)
		if err != nil {
			logging.Warnf("DNS hijack flow for %s -> %s unavailable: %v", peer, target, err)
			return true
		}
		var release func()
		if flow != nil {
			release = flow.Release
		}
		s.dns.SubmitPacket(packet, func(answer []byte) error {
			reply, err := listener.UDPReply(flow, peer, target)
			if err != nil {
				logging.Warnf("DNS hijack reply socket for %s -> %s failed: %v", peer, target, err)
				return err
			}
			defer reply.Close()
			if err := reply.Write(answer); err != nil {
				logging.Warnf("DNS hijack reply write to %s (as %s) failed: %v", peer, target, err)
				return err
			}
			return nil
		}, release)
		return true
	}
}
