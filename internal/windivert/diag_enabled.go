//go:build windivert_diag

package windivert

import (
	"sync/atomic"
	"time"
)

const diagEnabled = true

func diagNow() int64 { return time.Now().UnixNano() }

type batchDiag struct {
	recvBytes             atomic.Uint64
	passthroughPackets    atomic.Uint64
	rewrittenPackets      atomic.Uint64
	consumedPackets       atomic.Uint64
	droppedPackets        atomic.Uint64
	fragmentPackets       atomic.Uint64
	eligibleDirectBatches atomic.Uint64
	eligibleDirectPackets atomic.Uint64
	directSendBatches     atomic.Uint64
	directSendPackets     atomic.Uint64
	copyBytes             atomic.Uint64
	recvNs                atomic.Int64
	processNs             atomic.Int64
	sendNs                atomic.Int64
}

func (d *batchDiag) onRecv(nBytes uint64, nPackets uint64, recvNs int64) {
	d.recvBytes.Add(nBytes)
	d.recvNs.Add(recvNs)
}

func (d *batchDiag) onPacket(passthrough, rewritten, consumed, dropped, fragmented bool, procNs int64) {
	if passthrough {
		d.passthroughPackets.Add(1)
	}
	if rewritten {
		d.rewrittenPackets.Add(1)
	}
	if consumed {
		d.consumedPackets.Add(1)
	}
	if dropped {
		d.droppedPackets.Add(1)
	}
	if fragmented {
		d.fragmentPackets.Add(1)
	}
	d.processNs.Add(procNs)
}

func (d *batchDiag) onBatchDecision(eligibleDirect bool, nPackets uint64, copyBytes uint64, directSent bool, sendNs int64) {
	if eligibleDirect {
		d.eligibleDirectBatches.Add(1)
		d.eligibleDirectPackets.Add(nPackets)
	}
	if directSent {
		d.directSendBatches.Add(1)
		d.directSendPackets.Add(nPackets)
	}
	if copyBytes > 0 {
		d.copyBytes.Add(copyBytes)
	}
	if sendNs > 0 {
		d.sendNs.Add(sendNs)
	}
}

func (d *batchDiag) addToStats(stats map[string]any) {
	stats["diag_recv_bytes"] = d.recvBytes.Load()
	stats["diag_passthrough_packets"] = d.passthroughPackets.Load()
	stats["diag_rewritten_packets"] = d.rewrittenPackets.Load()
	stats["diag_consumed_packets"] = d.consumedPackets.Load()
	stats["diag_dropped_packets"] = d.droppedPackets.Load()
	stats["diag_fragment_packets"] = d.fragmentPackets.Load()
	stats["diag_eligible_direct_batches"] = d.eligibleDirectBatches.Load()
	stats["diag_eligible_direct_packets"] = d.eligibleDirectPackets.Load()
	stats["diag_direct_send_batches"] = d.directSendBatches.Load()
	stats["diag_direct_send_packets"] = d.directSendPackets.Load()
	stats["diag_copy_bytes"] = d.copyBytes.Load()
	stats["diag_recv_ns"] = d.recvNs.Load()
	stats["diag_process_ns"] = d.processNs.Load()
	stats["diag_send_ns"] = d.sendNs.Load()
}
