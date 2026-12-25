//go:build !windivert_diag

package windivert

type batchDiag struct{}

const diagEnabled = false

func diagNow() int64 { return 0 }

func (d *batchDiag) onRecv(nBytes uint64, nPackets uint64, recvNs int64) {}
func (d *batchDiag) onPacket(passthrough, rewritten, consumed, dropped, fragmented bool, procNs int64) {
}
func (d *batchDiag) onBatchDecision(eligibleDirect bool, nPackets uint64, copyBytes uint64, directSent bool, sendNs int64) {
}
func (d *batchDiag) addToStats(stats map[string]any) {}
