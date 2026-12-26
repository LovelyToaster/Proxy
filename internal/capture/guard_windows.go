package capture

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/packetbuf"
	"proxy.local/m0/internal/windivert"
)

type windowsBackend interface {
	Close() error
	Done() <-chan struct{}
	CheckUpstreams() error
	AcquireTCP(*net.TCPConn) (target, source netip.AddrPort, release func(), err error)
	PacketStats() map[string]any
	UDPDrops() (uint64, error)
	ReadPacket([]byte) (int, netip.AddrPort, netip.AddrPort, error)
	AcquireUDP(netip.AddrPort) (context.Context, func(), error)
	ReplyPacketFrom(netip.AddrPort, netip.AddrPort, []byte) error
}

type Guard struct {
	mu             sync.RWMutex
	backend        windowsBackend
	completedDrops uint64
	dropsErr       error
	changed        chan struct{}
	stop           chan struct{}
	done           chan struct{}
	once           sync.Once
	err            error
}

func startWindowsGuard(c config.Capture, resolver *net.Resolver, upstreams ...map[string]config.Outbound) (*Guard, error) {
	start := func() (windowsBackend, error) {
		backend, err := windivert.StartCaptureResolved(c, resolver, upstreams...)
		if err != nil {
			return nil, err
		}
		return backend, nil
	}
	backend, err := start()
	if errors.Is(err, windivert.ErrUpstreamUnavailable) {
		if driverErr := windivert.CheckCaptureDriver(); driverErr != nil {
			return nil, driverErr
		}
		logging.Infof("等待本机上游，透明接管已暂停：%v", err)
	} else if err != nil {
		return nil, err
	}
	g := &Guard{backend: backend, changed: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	go g.run(start, backend)
	return g, nil
}

func (g *Guard) run(start func() (windowsBackend, error), backend windowsBackend) {
	defer close(g.done)
	defer func() {
		if backend != nil {
			g.err = errors.Join(g.err, g.retire(backend))
		}
	}()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	var waitingSince time.Time
	if backend == nil {
		waitingSince = time.Now()
		logging.Debugf("WinDivert 等待恢复 reason=upstream_unavailable")
	}
	for {
		var backendDone <-chan struct{}
		if backend != nil {
			backendDone = backend.Done()
		}
		select {
		case <-g.stop:
			return
		case <-backendDone:
			g.err = errors.New("WinDivert 接管意外停止")
			return
		case <-ticker.C:
		}
		if backend == nil {
			next, err := start()
			if errors.Is(err, windivert.ErrUpstreamUnavailable) {
				continue
			}
			if err != nil {
				g.err = err
				return
			}
			backend = next
			logging.Debugf("WinDivert 恢复完成 duration=%s", time.Since(waitingSince).Round(time.Millisecond))
			g.publish(backend)
			logging.Infof("本机上游已就绪，透明接管已启用")
			continue
		}
		if err := backend.CheckUpstreams(); err != nil {
			if !errors.Is(err, windivert.ErrUpstreamUnavailable) {
				g.err = err
				return
			}
			waitingSince = time.Now()
			g.err = g.retire(backend)
			backend = nil
			if g.err != nil {
				return
			}
			logging.Debugf("WinDivert 等待恢复 reason=upstream_unavailable")
			logging.Infof("等待本机上游，透明接管已暂停：%v", err)
		}
	}
}

func (g *Guard) publish(backend windowsBackend) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.publishLocked(backend)
}

func (g *Guard) publishLocked(backend windowsBackend) {
	g.backend = backend
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *Guard) retire(backend windowsBackend) error {
	err := backend.Close()
	drops, dropsErr := backend.UDPDrops()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.backend == backend {
		if dropsErr != nil {
			g.dropsErr = errors.Join(g.dropsErr, dropsErr)
		} else {
			g.completedDrops += drops
		}
		g.publishLocked(nil)
	}
	return err
}

func (g *Guard) snapshot() (windowsBackend, <-chan struct{}) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.backend, g.changed
}

func (g *Guard) State() string {
	if g == nil {
		return StateOff
	}
	if backend, _ := g.snapshot(); backend != nil {
		return StateActive
	}
	return StateWaitingUpstream
}

func (g *Guard) Done() <-chan struct{} {
	if g == nil {
		return nil
	}
	return g.done
}

func (g *Guard) Close() error {
	if g == nil {
		return nil
	}
	g.once.Do(func() { close(g.stop) })
	<-g.done
	return g.err
}

func (g *Guard) acquireTCP(conn *net.TCPConn) (TCPFlow, error) {
	backend, _ := g.snapshot()
	if backend == nil {
		return TCPFlow{}, net.ErrClosed
	}
	target, source, release, err := backend.AcquireTCP(conn)
	return TCPFlow{Target: target, Source: source, Release: release}, err
}

func (g *Guard) acquireUDP(peer netip.AddrPort) (*UDPFlow, error) {
	backend, _ := g.snapshot()
	if backend == nil {
		return nil, net.ErrClosed
	}
	ctx, release, err := backend.AcquireUDP(peer)
	if err != nil {
		return nil, err
	}
	return &UDPFlow{
		Context: ctx, Release: release,
		Send: func(target netip.AddrPort, payload []byte) error {
			return backend.ReplyPacketFrom(peer, target, payload)
		},
	}, nil
}

func (g *Guard) udpDrops() (uint64, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.backend == nil || g.dropsErr != nil {
		return g.completedDrops, g.dropsErr
	}
	drops, err := g.backend.UDPDrops()
	if err != nil {
		return g.completedDrops, err
	}
	return g.completedDrops + drops, nil
}

type ownedPacketBackend interface {
	ReadOwnedPacket() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error)
}

func (g *Guard) readPacket(data []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	for {
		backend, changed := g.snapshot()
		if backend != nil {
			n, peer, target, err := backend.ReadPacket(data)
			if !errors.Is(err, net.ErrClosed) {
				return n, peer, target, err
			}
		}
		select {
		case <-g.done:
			return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
		case <-changed:
		}
	}
}

func (g *Guard) readOwnedPacket() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error) {
	for {
		backend, changed := g.snapshot()
		if backend != nil {
			if owned, ok := backend.(ownedPacketBackend); ok {
				buf, peer, target, err := owned.ReadOwnedPacket()
				if !errors.Is(err, net.ErrClosed) {
					if err != nil {
						buf.Release()
						return packetbuf.Buffer{}, peer, target, err
					}
					return buf, peer, target, nil
				}
				buf.Release()
			} else {
				tmp := packetbuf.Get(65535)
				n, peer, target, err := backend.ReadPacket(tmp.Bytes())
				if !errors.Is(err, net.ErrClosed) {
					if err != nil {
						tmp.Release()
						return packetbuf.Buffer{}, peer, target, err
					}
					buf := packetbuf.CopyWithHeadroom(tmp.Bytes()[:n], packetbuf.SOCKS5Headroom)
					tmp.Release()
					return buf, peer, target, nil
				}
				tmp.Release()
			}
		}
		select {
		case <-g.done:
			return packetbuf.Buffer{}, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
		case <-changed:
		}
	}
}
