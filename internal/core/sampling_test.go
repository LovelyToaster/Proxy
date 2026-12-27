package core

import (
	"testing"
	"time"

	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
)

func TestSnapshotFieldMapping(t *testing.T) {
	s := &state{
		connected:              map[string]uint64{"direct": 31},
		tcpOutboundFailed:      map[string]uint64{"direct": 32},
		tcpOutboundRelayFailed: map[string]uint64{"direct": 33},
	}
	s.tcpRejected.Store(1)
	s.tcpRoutingFailed.Store(2)
	s.tcpPrepareFailed.Store(3)
	s.tcpDialFailed.Store(4)
	s.tcpRelayFailed.Store(5)
	s.tcpIPv4.Store(6)
	s.tcpIPv6.Store(7)
	s.ipv6Attempts.Store(8)
	s.ipv6Fallbacks.Store(9)
	var zero uint64
	udp := session.Stats{
		Opened:        map[string]uint64{"direct": 21},
		OpenedFailed:  map[string]uint64{"direct": 22},
		SessionFailed: map[string]uint64{"direct": 23},
		IPv4Opened:    24, IPv6Opened: 25, PendingBytes: 26, PendingLimit: 27,
		Drops:          session.Drops{InvalidInput: 10, NoRoute: 11, SessionLimit: 12, QueueFull: 13, Budget: 14, SessionExit: 15},
		Failures:       session.Failures{Open: 16, ReplySetup: 17, Send: 18, Receive: 19, ReplyWrite: 20},
		CaptureDropped: &zero,
	}
	snap := s.statsSnapshot(udp)
	s.connected["direct"], s.tcpOutboundFailed["direct"], s.tcpOutboundRelayFailed["direct"] = 0, 0, 0
	if snap.TCPConnected["direct"] != 31 || snap.TCPOutboundFailed["direct"] != 32 || snap.TCPOutboundRelayFailed["direct"] != 33 {
		t.Fatal("TCP snapshot aliases mutable counters")
	}
	if snap.TCPErrors != (stats.TCPErrors{LimitRejected: 1, RoutingFailed: 2, PrepareFailed: 3, DialFailed: 4, RelayFailed: 5}) ||
		snap.TCPIPv4 != 6 || snap.TCPIPv6 != 7 || snap.IPv6Attempts != 8 || snap.IPv6Fallbacks != 9 {
		t.Fatalf("TCP mapping: %+v", snap)
	}
	if snap.UDPDrops != stats.UDPDrops(udp.Drops) || snap.UDPFailures != stats.UDPFailures(udp.Failures) ||
		snap.UDPOpened["direct"] != 21 || snap.UDPOutboundFailed["direct"] != 22 || snap.UDPOutboundSessionFailed["direct"] != 23 ||
		snap.UDPIPv4 != 24 || snap.UDPIPv6 != 25 || snap.KernelDropped != nil || snap.CaptureDropped == nil || *snap.CaptureDropped != 0 {
		t.Fatalf("UDP mapping: %+v", snap)
	}
	live := s.statsLiveContext(udp)
	if live.PendingBytes != 26 || live.PendingLimit != 27 {
		t.Fatalf("live: %+v", live)
	}
}

func TestOrderedSampling(t *testing.T) {
	s := &state{udp: session.NewUDP(nil), connected: map[string]uint64{"direct": 10}, startedAt: time.Now().Add(-48 * time.Hour)}
	defer s.udp.Close()
	overview, err := s.Overview()
	if err != nil || overview.StatsRange != stats.RangeSession {
		t.Fatalf("disabled stats range=%s err=%v", overview.StatsRange, err)
	}
	s.statsStore = stats.NewStore(stats.Options{StartedAt: s.startedAt, RetentionDays: 7})
	overview, err = s.Overview()
	if err != nil || overview.StatsRange != stats.Range24H {
		t.Fatalf("enabled stats range=%s err=%v", overview.StatsRange, err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	first := true
	s.kernelUDPDrops = func() (uint64, error) {
		s.mu.Lock()
		pause := first
		first = false
		s.mu.Unlock()
		if pause {
			close(entered)
			<-release
		}
		return 0, nil
	}
	done := make(chan error, 2)
	query := func() { _, err := s.Stats(stats.Range24H); done <- err }
	go query()
	<-entered
	s.mu.Lock()
	s.connected["direct"] = 11
	s.mu.Unlock()
	go query()
	select {
	case err := <-done:
		close(release)
		<-done
		t.Fatalf("later sample overtook the blocked sample: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	s.connected["direct"] = 12
	r, err := s.Stats(stats.Range24H)
	if err != nil || r.Summary.TCP.Connections != 12 {
		t.Fatalf("connections=%d err=%v", r.Summary.TCP.Connections, err)
	}
}
