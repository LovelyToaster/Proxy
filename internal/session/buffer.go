package session

import "sync"

type sendBufferClass struct {
	size int
	pool sync.Pool
}

// Keep common small and QUIC datagrams close to their payload size.
var sendClasses = func() []*sendBufferClass {
	var classes []*sendBufferClass
	for _, size := range []int{64, 128, 256, 512, 1024, 1280, 1536, 2048, 4096, 8192, 16384, 32768, 65536} {
		c := &sendBufferClass{size: size}
		c.pool.New = func() any { b := make([]byte, size); return &b }
		classes = append(classes, c)
	}
	return classes
}()

func sendClass(n int) *sendBufferClass {
	for _, c := range sendClasses {
		if n <= c.size {
			return c
		}
	}
	panic("UDP datagram exceeds receive buffer")
}

func (m *UDP) release(p udpPacket) {
	size := cap(*p.buf)
	sendClass(size).pool.Put(p.buf)
	m.pendingBytes.Add(-int64(size))
}
