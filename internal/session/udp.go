package session

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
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
