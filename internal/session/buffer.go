package session

func (m *UDP) release(p udpPacket) {
	size := p.buf.ClassSize()
	p.buf.Release()
	m.pendingBytes.Add(-int64(size))
}
