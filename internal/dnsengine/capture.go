package dnsengine

import (
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

var dnsPacketPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func (e *Engine) HandleStream(conn net.Conn) {
	channel := &dns.Conn{Conn: conn}
	for range 32 {
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		query, err := channel.ReadMsg()
		if err != nil {
			return
		}
		answer := e.handle(query)
		conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if channel.WriteMsg(answer) != nil {
			return
		}
	}
}

// SubmitPacket applies backpressure before copying or starting a worker.
// It releases the caller's optional reply lease on every completion path.
func (e *Engine) SubmitPacket(packet []byte, send func([]byte) error, release func()) {
	start := time.Now()
	e.queries.Add(1)
	reject := func() {
		e.failed.Add(1)
		e.recordLatency(outcomeFailure, time.Since(start))
		if release != nil {
			release()
		}
	}
	if len(packet) > 4096 {
		reject()
		return
	}
	select {
	case e.workers <- struct{}{}:
	default:
		reject()
		return
	}
	bufPtr := dnsPacketPool.Get().(*[]byte)
	n := copy(*bufPtr, packet)
	wire := (*bufPtr)[:n]
	e.packets.Go(func() {
		defer func() { <-e.workers }()
		if release != nil {
			defer release()
		}
		q := new(dns.Msg)
		err := q.Unpack(wire)
		dnsPacketPool.Put(bufPtr)
		if err != nil || q.Response {
			e.failed.Add(1)
			e.recordLatency(outcomeFailure, time.Since(start))
			return
		}
		answer, outcome := e.answer(q)
		truncate(q, answer)
		wire, err := answer.Pack()
		if err != nil || send(wire) != nil {
			e.failed.Add(1)
			e.recordLatency(outcomeFailure, time.Since(start))
			return
		}
		e.recordLatency(outcome, time.Since(start))
	})
}
