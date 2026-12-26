package session

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/monotime"
	"proxy.local/m0/internal/outbound"
	"proxy.local/m0/internal/packetbuf"
)

const (
	maxPendingBytes = 8 << 20
	queueSize       = 64
)

type Route struct {
	Selected   string
	Generation uint64
	Name       string
	Outbound   config.Outbound
	Dialer     net.Dialer
	Network    config.Network
}

// RouteLookup resolves a normalized UDP target into a read-only Route template.
// Each UDP.Serve goroutine creates and owns its own RouteLookup instance.
type RouteLookup interface {
	Resolve(target netip.AddrPort) (*Route, error)
}

type Drops struct {
	InvalidInput uint64 `json:"invalid_input"`
	NoRoute      uint64 `json:"no_route"`
	SessionLimit uint64 `json:"session_limit"`
	QueueFull    uint64 `json:"queue_full"`
	Budget       uint64 `json:"budget"`
	SessionExit  uint64 `json:"session_exit"`
}

type Failures struct {
	Open       uint64 `json:"open"`
	ReplySetup uint64 `json:"reply_setup"`
	Send       uint64 `json:"send"`
	Receive    uint64 `json:"receive"`
	ReplyWrite uint64 `json:"reply_write"`
}

type Stats struct {
	Drops          Drops             `json:"drops"`
	Failures       Failures          `json:"failures"`
	PendingBytes   int64             `json:"pending_bytes"`
	PendingLimit   int64             `json:"pending_limit"`
	BudgetDropped  uint64            `json:"budget_dropped"`
	Active         int               `json:"active"`
	Dropped        uint64            `json:"dropped"`
	Failed         uint64            `json:"failed"`
	Opened         map[string]uint64 `json:"opened"`
	OpenedFailed   map[string]uint64 `json:"opened_failed,omitempty"`
	SessionFailed  map[string]uint64 `json:"session_failed,omitempty"`
	IPv4Opened     uint64            `json:"ipv4_opened,omitempty"`
	IPv6Opened     uint64            `json:"ipv6_opened,omitempty"`
	KernelDropped  *uint64           `json:"kernel_dropped,omitempty"`
	CaptureDropped *uint64           `json:"capture_dropped,omitempty"`
}

type UDP struct {
	ctx               context.Context
	cancel            context.CancelFunc
	resolve           func(netip.AddrPort) (Route, error)
	newLookup         func() RouteLookup
	onActive          func(int)
	mu                sync.Mutex
	sessions          map[flow]*association
	directSessions    map[directKey]*association
	opened            map[string]uint64
	openedFailed      map[string]uint64
	sessionFailed     map[string]uint64
	ipv4Opened        atomic.Uint64
	ipv6Opened        atomic.Uint64
	pendingBytes      atomic.Int64
	invalidInput      atomic.Uint64
	noRoute           atomic.Uint64
	sessionLimit      atomic.Uint64
	queueFull         atomic.Uint64
	budgetDropped     atomic.Uint64
	sessionExit       atomic.Uint64
	openFailure       atomic.Uint64
	replySetupFailure atomic.Uint64
	sendFailure       atomic.Uint64
	receiveFailure    atomic.Uint64
	replyWriteFailure atomic.Uint64
	failed            atomic.Uint64
	workers           sync.WaitGroup
}

type flow struct {
	listener *capture.PacketListener
	peer     netip.AddrPort
	target   netip.AddrPort
}

type directKey struct {
	listener *capture.PacketListener
	peer     netip.AddrPort
	outbound string
	v6       bool
}

type udpPacket struct {
	buf    packetbuf.Buffer
	target netip.AddrPort
}

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type association struct {
	packets    chan udpPacket
	outbound   string
	generation uint64
	udpFlow    *capture.UDPFlow
}

func newAssociation(listener *capture.PacketListener, peer netip.AddrPort, route *Route) (*association, error) {
	flow, err := listener.BindUDP(peer)
	if err != nil {
		return nil, err
	}
	return &association{packets: make(chan udpPacket, queueSize), outbound: route.Name, generation: route.Generation, udpFlow: flow}, nil
}

func (a *association) context(parent context.Context) (context.Context, func()) {
	if a.udpFlow == nil {
		return parent, func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(a.udpFlow.Context, cancel)
	if a.udpFlow.Context.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
		a.udpFlow.Release()
	}
}

func NewUDP(resolve func(netip.AddrPort) (Route, error)) *UDP {
	ctx, cancel := context.WithCancel(context.Background())
	return &UDP{
		ctx:            ctx,
		cancel:         cancel,
		resolve:        resolve,
		sessions:       make(map[flow]*association),
		directSessions: make(map[directKey]*association),
		opened:         make(map[string]uint64),
		openedFailed:   make(map[string]uint64),
		sessionFailed:  make(map[string]uint64),
	}
}

// SetActiveObserver registers an optional lock-free observer called when active UDP session count changes.
func (m *UDP) SetActiveObserver(fn func(int)) {
	m.mu.Lock()
	m.onActive = fn
	active := len(m.sessions) + len(m.directSessions)
	m.mu.Unlock()
	if fn != nil {
		fn(active)
	}
}

func (m *UDP) notifyActiveLocked() {
	if m.onActive != nil {
		m.onActive(len(m.sessions) + len(m.directSessions))
	}
}

// NewUDPWithLookup creates a UDP session manager that instantiates a dedicated
// RouteLookup per listener goroutine to avoid per-packet Route value copies.
func NewUDPWithLookup(factory func() RouteLookup) *UDP {
	m := NewUDP(nil)
	m.newLookup = factory
	return m
}

func (m *UDP) Serve(listener *capture.PacketListener, intercept func([]byte, netip.AddrPort, netip.AddrPort) bool) error {
	var lookup RouteLookup
	if m.newLookup != nil {
		lookup = m.newLookup()
	}
	if listener.ReadOwnedPacket != nil {
		for {
			pkt, peer, target, err := listener.ReadOwnedPacket()
			if errors.Is(err, capture.ErrInvalidDatagram) {
				pkt.Release()
				m.invalidInput.Add(1)
				continue
			}
			if err != nil {
				pkt.Release()
				return err
			}
			if intercept != nil && intercept(pkt.Bytes(), peer, target) {
				pkt.Release()
				continue
			}
			m.submitOwnedWithLookup(lookup, listener, peer, target, pkt)
		}
	}
	payload := make([]byte, 65535)
	for {
		n, peer, target, err := listener.ReadPacket(payload)
		if errors.Is(err, capture.ErrInvalidDatagram) {
			m.invalidInput.Add(1)
			continue
		}
		if err != nil {
			return err
		}
		if intercept != nil && intercept(payload[:n], peer, target) {
			continue
		}
		m.submitWithLookup(lookup, listener, peer, target, payload[:n])
	}
}

// Close is called after the listeners have stopped submitting datagrams.
func (m *UDP) Close() {
	m.cancel()
	m.workers.Wait()
}

func (m *UDP) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	opened := make(map[string]uint64, len(m.opened))
	for name, n := range m.opened {
		opened[name] = n
	}
	openedFailed := make(map[string]uint64, len(m.openedFailed))
	for name, n := range m.openedFailed {
		openedFailed[name] = n
	}
	sessionFailed := make(map[string]uint64, len(m.sessionFailed))
	for name, n := range m.sessionFailed {
		sessionFailed[name] = n
	}
	drops := Drops{
		InvalidInput: m.invalidInput.Load(), NoRoute: m.noRoute.Load(), SessionLimit: m.sessionLimit.Load(),
		QueueFull: m.queueFull.Load(), Budget: m.budgetDropped.Load(), SessionExit: m.sessionExit.Load(),
	}
	return Stats{
		Drops:        drops,
		Failures:     Failures{Open: m.openFailure.Load(), ReplySetup: m.replySetupFailure.Load(), Send: m.sendFailure.Load(), Receive: m.receiveFailure.Load(), ReplyWrite: m.replyWriteFailure.Load()},
		PendingBytes: m.pendingBytes.Load(), PendingLimit: maxPendingBytes,
		BudgetDropped: drops.Budget, Active: len(m.sessions) + len(m.directSessions),
		Dropped: drops.InvalidInput + drops.NoRoute + drops.SessionLimit + drops.QueueFull + drops.Budget + drops.SessionExit,
		Failed:  m.failed.Load(), Opened: opened, OpenedFailed: openedFailed, SessionFailed: sessionFailed,
		IPv4Opened: m.ipv4Opened.Load(), IPv6Opened: m.ipv6Opened.Load(),
	}
}

func (m *UDP) submit(listener *capture.PacketListener, peer, target netip.AddrPort, payload []byte) {
	var lookup RouteLookup
	if m.newLookup != nil {
		lookup = m.newLookup()
	}
	m.submitWithLookup(lookup, listener, peer, target, payload)
}

func (m *UDP) submitOwnedWithLookup(lookup RouteLookup, listener *capture.PacketListener, peer, target netip.AddrPort, pkt packetbuf.Buffer) {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	var route *Route
	var err error
	if lookup != nil {
		route, err = lookup.Resolve(target)
	} else {
		var resolved Route
		resolved, err = m.resolve(target)
		route = &resolved
	}
	if err != nil {
		pkt.Release()
		m.noRoute.Add(1)
		m.failed.Add(1)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// All producers hold mu. Consumers can only decrease the pending charge.
	charge := pkt.ClassSize()
	if m.pendingBytes.Load()+int64(charge) > maxPendingBytes {
		pkt.Release()
		m.budgetDropped.Add(1)
		return
	}
	selected, err := m.selectSessionLocked(listener, peer, target, route)
	if err != nil {
		pkt.Release()
		m.failed.Add(1)
		if m.recordFailure(&m.replySetupFailure, err) {
			m.openedFailed[route.Name]++
		}
		return
	}
	if selected == nil {
		pkt.Release()
		m.sessionLimit.Add(1)
		return
	}
	packets := selected.packets
	if len(packets) == cap(packets) {
		pkt.Release()
		m.queueFull.Add(1)
		return
	}
	if logging.Default.Enabled(m.ctx, slog.LevelDebug) {
		logging.Debugf("UDP enqueue %s: rule=%s selected=%s generation=%d actual=%s generation=%d",
			target, route.Selected, route.Name, route.Generation, selected.outbound, selected.generation)
	}
	m.pendingBytes.Add(int64(charge))
	packets <- udpPacket{buf: pkt, target: target}
}

func (m *UDP) selectSessionLocked(listener *capture.PacketListener, peer, target netip.AddrPort, route *Route) (*association, error) {
	var err error
	if route.Outbound.Type == "direct" {
		k := directKey{listener: listener, peer: peer, outbound: route.Name, v6: target.Addr().Is6()}
		a := m.directSessions[k]
		if a == nil && len(m.sessions)+len(m.directSessions) < route.Network.MaxUDPSessions {
			a, err = newAssociation(listener, peer, route)
			if err != nil {
				return nil, err
			}
			m.directSessions[k] = a
			m.notifyActiveLocked()
			// Only the new worker needs a heap-backed copy of the route.
			initial := *route
			m.workers.Go(func() { m.runDirect(k, a, initial) })
		}
		return a, nil
	}
	k := flow{listener: listener, peer: peer, target: target}
	a := m.sessions[k]
	if a == nil && len(m.sessions)+len(m.directSessions) < route.Network.MaxUDPSessions {
		a, err = newAssociation(listener, peer, route)
		if err != nil {
			return nil, err
		}
		m.sessions[k] = a
		m.notifyActiveLocked()
		initial := *route
		m.workers.Go(func() { m.run(k, a, initial) })
	}
	return a, nil
}

func (m *UDP) submitWithLookup(lookup RouteLookup, listener *capture.PacketListener, peer, target netip.AddrPort, payload []byte) {
	target = netip.AddrPortFrom(target.Addr().Unmap(), target.Port())
	var route *Route
	var err error
	if lookup != nil {
		route, err = lookup.Resolve(target)
	} else {
		var resolved Route
		resolved, err = m.resolve(target)
		route = &resolved
	}
	if err != nil {
		m.noRoute.Add(1)
		m.failed.Add(1)
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// All producers hold mu. Consumers can only decrease the pending charge.
	charge := packetbuf.ClassSize(len(payload))
	if m.pendingBytes.Load()+int64(charge) > maxPendingBytes {
		m.budgetDropped.Add(1)
		return
	}
	selected, err := m.selectSessionLocked(listener, peer, target, route)
	if err != nil {
		m.failed.Add(1)
		if m.recordFailure(&m.replySetupFailure, err) {
			m.openedFailed[route.Name]++
		}
		return
	}
	if selected == nil {
		m.sessionLimit.Add(1)
		return
	}
	packets := selected.packets
	if len(packets) == cap(packets) {
		m.queueFull.Add(1)
		return
	}
	if logging.Default.Enabled(m.ctx, slog.LevelDebug) {
		logging.Debugf("UDP enqueue %s: rule=%s selected=%s generation=%d actual=%s generation=%d",
			target, route.Selected, route.Name, route.Generation, selected.outbound, selected.generation)
	}
	m.pendingBytes.Add(int64(charge))
	buf := packetbuf.CopyWithHeadroom(payload, packetbuf.SOCKS5Headroom)
	packets <- udpPacket{buf: buf, target: target}
}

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
