package session

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/monotime"
	"proxy.local/m0/internal/outbound"
	"proxy.local/m0/internal/packetbuf"
)

func (m *UDP) runDirect(key directKey, session *association, route Route) {
	ctx, release := session.context(m.ctx)
	defer release()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.directSessions, key)
		m.notifyActiveLocked()
		close(session.packets)
		for pending := range session.packets {
			m.release(pending)
			m.sessionExit.Add(1)
		}
	}()
	conn, err := outbound.ListenDirectUDP(ctx, route.Dialer, key.v6)
	if err != nil {
		m.failed.Add(1)
		m.recordFailure(&m.openFailure, err)
		if m.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			m.mu.Lock()
			m.openedFailed[route.Name]++
			m.mu.Unlock()
		}
		return
	}
	defer conn.Close()
	m.mu.Lock()
	m.opened[route.Name]++
	m.mu.Unlock()
	if key.v6 {
		m.ipv6Opened.Add(1)
	} else {
		m.ipv4Opened.Add(1)
	}
	var sessionFailedOnce atomic.Bool
	markSessionFailed := func() {
		if sessionFailedOnce.CompareAndSwap(false, true) {
			m.mu.Lock()
			m.sessionFailed[route.Name]++
			m.mu.Unlock()
		}
	}

	activity := monotime.NewIdleDeadline(route.Network.UDPTimeout)
	touch := func() {
		if deadline, update := activity.Next(); update {
			_ = conn.SetDeadline(deadline)
		}
	}
	touch()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	received := make(chan struct{})
	go func() {
		defer close(received)
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		payload := *bufPtr
		var lastRemote netip.AddrPort
		var lastReply capture.Reply
		closeLast := func() {
			if lastReply.Close != nil {
				lastReply.Close()
				lastReply = capture.Reply{}
				lastRemote = netip.AddrPort{}
			}
		}
		defer closeLast()
		for {
			n, remote, err := conn.ReadFromUDPAddrPort(payload)
			if err != nil {
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					if m.recordFailure(&m.receiveFailure, err) {
						markSessionFailed()
					}
				}
				return
			}
			remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
			if remote != lastRemote || lastReply.Write == nil {
				closeLast()
				reply, err := key.listener.UDPReply(session.udpFlow, key.peer, remote)
				if err != nil {
					if m.recordFailure(&m.replySetupFailure, err) {
						markSessionFailed()
					}
					if errors.Is(err, net.ErrClosed) {
						return
					}
					continue
				}
				lastRemote = remote
				lastReply = reply
			}
			if err := lastReply.Write(payload[:n]); err != nil {
				if m.recordFailure(&m.replyWriteFailure, err) {
					markSessionFailed()
				}
				closeLast()
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			touch()
		}
	}()
	defer func() { conn.Close(); <-received }()

	for {
		select {
		case <-ctx.Done():
			return
		case <-received:
			return
		case packet := <-session.packets:
			_, err := conn.WriteToUDPAddrPort(packet.buf.Bytes(), packet.target)
			m.release(packet)
			if err != nil {
				m.failed.Add(1)
				if m.recordFailure(&m.sendFailure, err) {
					markSessionFailed()
				}
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			touch()
		}
	}
}

func (m *UDP) run(key flow, session *association, route Route) {
	ctx, release := session.context(m.ctx)
	defer release()
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.sessions, key)
		m.notifyActiveLocked()
		close(session.packets)
		for pending := range session.packets {
			m.release(pending)
			m.sessionExit.Add(1)
		}
	}()
	conn, err := outbound.DialUDP(ctx, route.Dialer, route.Outbound, key.target, route.Network.ConnectTimeout)
	if err != nil {
		m.failed.Add(1)
		m.recordFailure(&m.openFailure, err)
		if m.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			m.mu.Lock()
			m.openedFailed[route.Name]++
			m.mu.Unlock()
		}
		return
	}
	defer conn.Close()
	reply, err := key.listener.UDPReply(session.udpFlow, key.peer, key.target)
	if err != nil {
		m.failed.Add(1)
		if m.recordFailure(&m.replySetupFailure, err) {
			m.mu.Lock()
			m.openedFailed[route.Name]++
			m.mu.Unlock()
		}
		return
	}
	defer reply.Close()
	m.mu.Lock()
	m.opened[route.Name]++
	m.mu.Unlock()
	if key.target.Addr().Unmap().Is6() {
		m.ipv6Opened.Add(1)
	} else {
		m.ipv4Opened.Add(1)
	}
	var sessionFailedOnce atomic.Bool
	markSessionFailed := func() {
		if sessionFailedOnce.CompareAndSwap(false, true) {
			m.mu.Lock()
			m.sessionFailed[route.Name]++
			m.mu.Unlock()
		}
	}

	activity := monotime.NewIdleDeadline(route.Network.UDPTimeout)
	touch := func() {
		if deadline, update := activity.Next(); update {
			_ = conn.SetDeadline(deadline)
		}
	}
	touch()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	received := make(chan struct{})
	go func() {
		defer close(received)
		bufPtr := udpBufPool.Get().(*[]byte)
		defer udpBufPool.Put(bufPtr)
		payload := *bufPtr
		for {
			n, err := conn.Read(payload)
			if err != nil {
				var timeout net.Error
				if !errors.As(err, &timeout) || !timeout.Timeout() {
					if m.recordFailure(&m.receiveFailure, err) {
						markSessionFailed()
					}
				}
				return
			}
			if err := reply.Write(payload[:n]); err != nil {
				if m.recordFailure(&m.replyWriteFailure, err) {
					markSessionFailed()
				}
				return
			}
			touch()
		}
	}()
	defer func() { conn.Close(); <-received }()

	type packetWriter interface {
		WritePacket(packetbuf.Buffer) (int, error)
	}
	pw, _ := conn.(packetWriter)

	for {
		select {
		case <-ctx.Done():
			return
		case <-received:
			return
		case packet := <-session.packets:
			var err error
			if pw != nil {
				_, err = pw.WritePacket(packet.buf)
			} else {
				_, err = conn.Write(packet.buf.Bytes())
			}
			m.release(packet)
			if err != nil {
				m.failed.Add(1)
				if m.recordFailure(&m.sendFailure, err) {
					markSessionFailed()
				}
				return
			}
			touch()
		}
	}
}

func (m *UDP) recordFailure(counter *atomic.Uint64, err error) bool {
	if m.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		counter.Add(1)
		return true
	}
	return false
}
