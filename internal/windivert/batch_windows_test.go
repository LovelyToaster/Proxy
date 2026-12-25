//go:build windows

package windivert

import (
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"

	"proxy.local/m0/internal/config"
)

func makeTestTCPPacket(src, dst netip.AddrPort, payloadLen int) []byte {
	is6 := src.Addr().Is6()
	ipHdr := 20
	if is6 {
		ipHdr = 40
	}
	tcpHdr := 20
	total := ipHdr + tcpHdr + payloadLen
	raw := make([]byte, total)
	if is6 {
		raw[0], raw[6], raw[7] = 0x60, 6, 64
		binary.BigEndian.PutUint16(raw[4:], uint16(tcpHdr+payloadLen))
		copy(raw[8:24], src.Addr().AsSlice())
		copy(raw[24:40], dst.Addr().AsSlice())
	} else {
		raw[0], raw[8], raw[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(raw[2:], uint16(total))
		binary.BigEndian.PutUint16(raw[10:], 0x1234)
		copy(raw[12:16], src.Addr().AsSlice())
		copy(raw[16:20], dst.Addr().AsSlice())
	}
	binary.BigEndian.PutUint16(raw[ipHdr:], src.Port())
	binary.BigEndian.PutUint16(raw[ipHdr+2:], dst.Port())
	raw[ipHdr+12] = 0x50
	raw[ipHdr+13] = 0x10 // ACK
	binary.BigEndian.PutUint16(raw[ipHdr+16:], 0x4321)
	return raw
}

func TestCaptureFilterScopeConsistency(t *testing.T) {
	appFull := config.Capture{
		Mode:               "windivert",
		Scope:              "application",
		WindowsApplication: `C:\test\client.exe`,
		IPv4:               true,
		IPv6:               true,
		Port:               15080,
		UDP:                true,
	}
	reqFull, repFull := splitCaptureFilters(appFull)
	if !strings.Contains(reqFull, "tcp.DstPort != 15080") || !strings.Contains(repFull, "tcp.SrcPort == 15080") {
		t.Fatalf("unexpected application full filters:\nreq=%s\nrep=%s", reqFull, repFull)
	}
	if strings.Contains(reqFull, "tcp.DstPort == 28443") {
		t.Fatalf("unscoped application filter unexpectedly restricted port: %s", reqFull)
	}

	appScoped := appFull
	appScoped.Ports = []uint16{28443}
	reqScoped, repScoped := splitCaptureFilters(appScoped)
	if !strings.Contains(reqScoped, "tcp.DstPort == 28443") || !strings.Contains(repScoped, "tcp.SrcPort == 15080") {
		t.Fatalf("unexpected port-scoped filters:\nreq=%s\nrep=%s", reqScoped, repScoped)
	}
	if strings.Contains(reqScoped, "tcp.DstPort != 15080") {
		t.Fatalf("port-scoped filter should not keep wildcard port expression: %s", reqScoped)
	}
}

func TestPacketStatsIncludesDiagnosticsWhenEnabled(t *testing.T) {
	g := newTestCapture()
	g.config.Scope = "application"
	g.receivedBatches.Add(3)
	g.receivedPackets.Add(12)
	g.sentBatches.Add(3)
	g.sentPackets.Add(12)
	g.diag.onRecv(18000, 12, 500)
	g.diag.onPacket(false, true, false, false, false, 100)
	g.diag.onBatchDecision(true, 12, 18000, false, 300)

	stats := g.PacketStats()
	if stats["recv_batches"].(uint64) != 3 || stats["recv_packets"].(uint64) != 12 {
		t.Fatalf("unexpected base stats: %+v", stats)
	}
	_, hasDiag := stats["diag_copy_bytes"]
	if diagEnabled && !hasDiag {
		t.Fatalf("expected diag fields when windivert_diag tag is enabled: %+v", stats)
	}
	if !diagEnabled && hasDiag {
		t.Fatalf("unexpected diag fields in production build: %+v", stats)
	}
}

func BenchmarkBatchSplitAndCopy(b *testing.B) {
	src := netip.MustParseAddrPort("127.0.0.1:45000")
	dst := netip.MustParseAddrPort("127.0.0.1:28443")
	for _, tc := range []struct {
		name       string
		count      int
		payloadLen int
	}{
		{name: "1x1460B", count: 1, payloadLen: 1460},
		{name: "8x1460B", count: 8, payloadLen: 1460},
		{name: "32x1460B", count: 32, payloadLen: 1460},
		{name: "4x65495B", count: 4, payloadLen: 65495},
	} {
		b.Run(tc.name, func(b *testing.B) {
			pkt := makeTestTCPPacket(src, dst, tc.payloadLen)
			raw := make([]byte, 0, len(pkt)*tc.count)
			addrs := make([][10]uint64, tc.count)
			for i := range tc.count {
				raw = append(raw, pkt...)
				addrs[i] = [10]uint64{0, (1 << 17) | (1 << 18), 1}
			}
			var storage [batchMax]capturedPacket
			pb := newPacketBatch(func(data []byte, a [][10]uint64) error {
				if len(data) != len(raw) || len(a) != tc.count {
					b.Fatalf("unexpected flush len=%d count=%d", len(data), len(a))
				}
				return nil
			})
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				packets, err := splitBatch(raw, addrs, storage[:0])
				if err != nil {
					b.Fatal(err)
				}
				for _, captured := range packets {
					if err := pb.add(captured.data, captured.address); err != nil {
						b.Fatal(err)
					}
				}
				if err := pb.flush(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
