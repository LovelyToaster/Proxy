package windivert

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/monotime"
	"proxy.local/m0/internal/packetbuf"
	"proxy.local/m0/internal/selfsocket"
)

type flowKey struct{ source, target netip.AddrPort }

const (
	tcpFlagFIN   = 0x01
	tcpFlagSYN   = 0x02
	tcpFlagRST   = 0x04
	tcpFlagACK   = 0x10
	tcpFINClient = 1
	tcpFINProxy  = 2
	tcpFlowDrain = 4 * time.Second
)

type tcpFlow struct {
	key         flowKey
	alias       netip.AddrPort
	reservation *net.TCPListener
	seen        monotime.Activity
	sequence    uint32
	address     [10]uint64
	external    bool
	accepted    bool // guarded by Capture.mu
	held        bool // guarded by Capture.mu
	fin         uint8
	retireAt    time.Time
}

// observeClose is called under Capture.mu. Repeated terminal packets do not
// extend the drain period, and a one-sided FIN keeps the other direction open.
func (f *tcpFlow) observeClose(flags byte, direction uint8, now time.Time) {
	if flags&tcpFlagFIN != 0 {
		f.fin |= direction
	}
	if f.retireAt.IsZero() && (flags&tcpFlagRST != 0 || f.fin == tcpFINClient|tcpFINProxy) {
		f.retireAt = now.Add(tcpFlowDrain)
	}
}

func (f *tcpFlow) touch(now time.Time) {
	f.seen.Touch(monotime.Tick(now), time.Second+time.Nanosecond)
}

type udpFlow struct {
	source     netip.AddrPort
	lastTarget netip.AddrPort
	cookie     uint64
	template   udpHeaderTemplate
	address    [10]uint64
	seen       time.Duration
	external   bool
	holders    int
}
type datagram struct {
	buf          packetbuf.Buffer
	peer, target netip.AddrPort
}

var udpTokenSequence atomic.Uint64

type flowEvents struct {
	tcpFull       atomic.Uint64
	udpFull       atomic.Uint64
	expiredTokens atomic.Uint64
}

type flowSweep struct {
	tcp, udp               int
	removedTCP, removedUDP int
}

type Capture struct {
	lib                *library
	handle             uintptr
	replyHandle        uintptr
	forwardHandle      uintptr
	inboundDNSHandle   uintptr
	loopbackIfIdx      uint32
	config             config.Capture
	mu                 sync.RWMutex
	io                 sync.RWMutex
	errMu              sync.Mutex
	tcp                map[flowKey]*tcpFlow
	reverse            map[netip.AddrPort]*tcpFlow
	udp                map[netip.AddrPort]*udpFlow
	tokens             map[uint64]*udpFlow
	packets            chan datagram
	done               chan struct{}
	replyDone          chan struct{}
	forwardDone        chan struct{}
	inboundDNSDone     chan struct{}
	producersWG        sync.WaitGroup
	stop, reaped       chan struct{}
	udpContext         context.Context
	cancelUDP          context.CancelFunc
	closing            atomic.Bool
	drops              atomic.Uint64
	once               sync.Once
	err, closeErr      error
	fragments          fragmentCache
	packetDrops        atomic.Uint64
	unknownHeaders     sync.Map
	exclusions         []string
	upstreamCandidates upstreamBypass
	upstreamPIDs       atomic.Pointer[upstreamOwners]
	flowLimit          int
	receivedBatches    atomic.Uint64
	receivedPackets    atomic.Uint64
	sentBatches        atomic.Uint64
	sentPackets        atomic.Uint64
	diag               batchDiag
	flowEvents         flowEvents
}

func StartCapture(c config.Capture, upstreamSets ...map[string]config.Outbound) (*Capture, error) {
	return StartCaptureResolved(c, nil, upstreamSets...)
}

func StartCaptureResolved(c config.Capture, resolver *net.Resolver, upstreamSets ...map[string]config.Outbound) (*Capture, error) {
	if c.Mode != "windivert" {
		return nil, errors.New("invalid WinDivert capture mode")
	}
	if err := config.ValidateCapture(c); err != nil {
		return nil, err
	}
	exclusions := append([]string(nil), c.ExcludeApplications...)
	var bypass upstreamBypass
	var owners upstreamOwners
	limit := 256
	if isHostScope(c.Scope) {
		limit = 4096
		if len(upstreamSets) > 0 {
			discovered, err := discoverUpstreamBypass(upstreamSets[0], resolver)
			if err != nil {
				return nil, err
			}
			bypass = discovered
			owners, err = bypass.owners(lookupEndpointPID, windows.GetCurrentProcessId())
			if err != nil {
				return nil, err
			}
		}
	}
	if c.Scope != "global" && c.Scope != "gateway" {
		app, err := os.Stat(c.WindowsApplication)
		if err != nil {
			return nil, err
		}
		selfPath, err := os.Executable()
		if err != nil {
			return nil, err
		}
		self, err := os.Stat(selfPath)
		if err != nil {
			return nil, err
		}
		if !app.Mode().IsRegular() || os.SameFile(app, self) {
			return nil, errors.New("windows_application must be a separate regular executable")
		}
	}
	var ifIdxs []uint32
	var loopbackIfIdx uint32
	if c.Scope == "gateway" {
		var err error
		ifIdxs, err = resolveInterfaceIndexes(c.Interfaces)
		if err != nil {
			return nil, err
		}
		loopbackIfIdx = findLoopbackInterfaceIndex()
	}
	lib, _, err := load()
	if err != nil {
		return nil, err
	}
	closeHandles := func(handles ...uintptr) {
		for _, h := range handles {
			if h != 0 {
				lib.closeHandle(h)
			}
		}
		lib.dll.Release()
	}
	reqFilter, repFilter := splitCaptureFilters(c)
	handle, err := lib.openHandle(reqFilter, layerNetwork, 0)
	if err != nil {
		closeHandles()
		return nil, err
	}
	replyHandle, err := lib.openHandle(repFilter, layerNetwork, 0)
	if err != nil {
		closeHandles(handle)
		return nil, err
	}
	var forwardHandle, inboundDNSHandle uintptr
	if c.Scope == "gateway" {
		forwardHandle, err = lib.openHandle(forwardCaptureFilter(c, ifIdxs), layerNetworkForward, 0)
		if err != nil {
			closeHandles(handle, replyHandle)
			return nil, err
		}
		lib.tuneHandle(forwardHandle)
		if inFilter := inboundDNSFilter(c, ifIdxs); inFilter != "" {
			inboundDNSHandle, err = lib.openHandle(inFilter, layerNetwork, 0)
			if err != nil {
				closeHandles(handle, replyHandle, forwardHandle)
				return nil, err
			}
			lib.tuneHandle(inboundDNSHandle)
		}
	}
	lib.tuneHandle(handle)
	lib.tuneHandle(replyHandle)
	g := &Capture{lib: lib, handle: handle, replyHandle: replyHandle, forwardHandle: forwardHandle, inboundDNSHandle: inboundDNSHandle,
		loopbackIfIdx: loopbackIfIdx, config: c, tcp: make(map[flowKey]*tcpFlow), reverse: make(map[netip.AddrPort]*tcpFlow),
		udp: make(map[netip.AddrPort]*udpFlow), tokens: make(map[uint64]*udpFlow), packets: make(chan datagram, 512),
		done: make(chan struct{}), replyDone: make(chan struct{}), stop: make(chan struct{}), reaped: make(chan struct{})}
	g.exclusions, g.flowLimit = exclusions, limit
	g.udpContext, g.cancelUDP = context.WithCancel(context.Background())
	g.upstreamCandidates = bypass
	if len(owners) > 0 {
		g.upstreamPIDs.Store(&owners)
	}
	g.producersWG.Add(1)
	go g.runHandle(g.handle, g.done, false, true)
	go g.runHandle(g.replyHandle, g.replyDone, false, false)
	if g.forwardHandle != 0 {
		g.forwardDone = make(chan struct{})
		g.producersWG.Add(1)
		go g.runHandle(g.forwardHandle, g.forwardDone, true, true)
	}
	if g.inboundDNSHandle != 0 {
		g.inboundDNSDone = make(chan struct{})
		g.producersWG.Add(1)
		go g.runHandle(g.inboundDNSHandle, g.inboundDNSDone, true, true)
	}
	go func() {
		g.producersWG.Wait()
		close(g.packets)
	}()
	go g.reap()
	return g, nil
}

func (g *Capture) Done() <-chan struct{}     { return g.done }
func (g *Capture) UDPDrops() (uint64, error) { return g.drops.Load(), nil }

func (g *Capture) CheckUpstreams() error {
	return g.refreshUpstreamOwners(lookupEndpointPID, windows.GetCurrentProcessId())
}

func (g *Capture) setErr(err error) {
	if err == nil {
		return
	}
	g.errMu.Lock()
	g.err = errors.Join(g.err, err)
	g.errMu.Unlock()
}

func (g *Capture) Close() error {
	g.once.Do(func() {
		g.closing.Store(true)
		g.cancelUDP()
		close(g.stop)
		g.lib.shutdown.Call(g.handle, 1)
		g.lib.shutdown.Call(g.replyHandle, 1)
		if g.forwardHandle != 0 {
			g.lib.shutdown.Call(g.forwardHandle, 1)
		}
		if g.inboundDNSHandle != 0 {
			g.lib.shutdown.Call(g.inboundDNSHandle, 1)
		}
		<-g.done
		<-g.replyDone
		if g.forwardDone != nil {
			<-g.forwardDone
		}
		if g.inboundDNSDone != nil {
			<-g.inboundDNSDone
		}
		<-g.reaped
		for packet := range g.packets {
			packet.buf.Release()
		}
		for _, packet := range g.fragments.Drain() {
			if err := g.send(packet.data, &packet.address, false); err != nil {
				g.setErr(err)
			}
		}
		g.mu.Lock()
		removedTCP, removedUDP := len(g.tcp), len(g.udp)
		for _, flow := range g.tcp {
			g.removeTCPFlowLocked(flow)
		}
		g.tcp = nil
		g.reverse = nil
		g.udp = nil
		g.tokens = nil
		g.mu.Unlock()
		logging.Debugf("WinDivert 关闭回收映射 tcp=%d udp=%d capacity=%d", removedTCP, removedUDP, g.flowLimit)
		g.io.Lock()
		errs := []error{g.err, g.lib.closeHandle(g.handle), g.lib.closeHandle(g.replyHandle)}
		if g.forwardHandle != 0 {
			errs = append(errs, g.lib.closeHandle(g.forwardHandle))
		}
		if g.inboundDNSHandle != 0 {
			errs = append(errs, g.lib.closeHandle(g.inboundDNSHandle))
		}
		errs = append(errs, g.lib.dll.Release())
		g.closeErr = errors.Join(errs...)
		g.io.Unlock()
	})
	return g.closeErr
}

func (g *Capture) send(data []byte, address *[10]uint64, modified bool) error {
	g.io.RLock()
	defer g.io.RUnlock()
	if g.closing.Load() {
		return net.ErrClosed
	}
	if modified {
		ok, _, err := g.lib.checksums.Call(uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(address)), 0)
		if ok == 0 {
			return fmt.Errorf("WinDivert checksums: %w", err)
		}
	}
	var sent uint32
	ok, _, err := g.lib.send.Call(g.handle, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&sent)), uintptr(unsafe.Pointer(address)))
	runtime.KeepAlive(data)
	runtime.KeepAlive(address)
	if ok == 0 {
		return fmt.Errorf("WinDivertSend: %w", err)
	}
	if sent != uint32(len(data)) {
		return errors.New("short WinDivert send")
	}
	return nil
}

func isNonFragmentPacket(raw []byte) bool {
	if len(raw) < 20 {
		return false
	}
	switch raw[0] >> 4 {
	case 4:
		return binary.BigEndian.Uint16(raw[6:8])&0x3FFF == 0
	case 6:
		if len(raw) < 40 {
			return false
		}
		return raw[6] == 6 || raw[6] == 17
	default:
		return false
	}
}

func (g *Capture) runHandle(handle uintptr, done chan struct{}, external bool, producer bool) {
	defer close(done)
	if producer {
		defer g.producersWG.Done()
	}
	data := make([]byte, batchBytes)
	var addresses [batchMax][10]uint64
	var storage [batchMax]capturedPacket
	passthrough := newPacketBatch(func(buf []byte, addrs [][10]uint64) error {
		return g.sendBatchOn(handle, buf, addrs)
	})
	injected := passthrough
	if handle != g.handle {
		injected = newPacketBatch(g.sendBatch)
	}
	emitTo := func(batch *packetBatch, raw []byte, address *[10]uint64, needsCsum bool) error {
		if needsCsum {
			ok, _, err := g.lib.checksums.Call(uintptr(unsafe.Pointer(&raw[0])), uintptr(len(raw)), uintptr(unsafe.Pointer(address)), 0)
			if ok == 0 {
				return fmt.Errorf("WinDivert checksums: %w", err)
			}
		}
		return batch.add(raw, *address)
	}
	for {
		var size uint32
		addressBytes := uint32(len(addresses) * 80)
		recvStart := diagNow()
		ok, _, err := g.lib.recvEx.Call(handle, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), uintptr(unsafe.Pointer(&size)), 0,
			uintptr(unsafe.Pointer(&addresses[0])), uintptr(unsafe.Pointer(&addressBytes)), 0)
		if ok == 0 {
			if !g.closing.Load() {
				g.setErr(fmt.Errorf("WinDivertRecvEx: %w", err))
			}
			return
		}
		if size == 0 || size > uint32(len(data)) || addressBytes == 0 || addressBytes%80 != 0 || addressBytes > uint32(len(addresses)*80) {
			g.setErr(errors.New("invalid captured batch length"))
			return
		}
		packets, err := splitBatch(data[:size], addresses[:addressBytes/80], storage[:0])
		if err != nil {
			g.setErr(err)
			return
		}
		g.receivedBatches.Add(1)
		g.receivedPackets.Add(uint64(len(packets)))
		if diagEnabled {
			g.diag.onRecv(uint64(size), uint64(len(packets)), diagNow()-recvStart)
		}
		var (
			diagEligible = diagEnabled && len(packets) > 0
			diagTarget   uint8 // 0=unset, 1=passthrough, 2=injected
			diagCopied   uint64
		)
		for _, captured := range packets {
			procStart := diagNow()
			raw, address := captured.data, captured.address
			if g.closing.Load() {
				if diagEnabled {
					diagEligible = false
					diagCopied += uint64(len(raw))
					g.diag.onPacket(true, false, false, false, false, diagNow()-procStart)
				}
				if err := emitTo(passthrough, raw, &address, false); err != nil {
					g.setErr(err)
					return
				}
				continue
			}
			var originals []capturedPacket
			if !g.closing.Load() && !isNonFragmentPacket(raw) {
				assembled, held, waiting, err := g.fragments.Add(raw, address, time.Now())
				if err != nil && !errors.Is(err, errProtected) {
					if diagEnabled {
						diagEligible = false
						g.diag.onPacket(false, false, false, true, true, diagNow()-procStart)
					}
					g.packetDrops.Add(1)
					continue
				}
				if waiting {
					if diagEnabled {
						diagEligible = false
						g.diag.onPacket(false, false, true, false, true, diagNow()-procStart)
					}
					continue
				}
				if err == nil {
					raw, originals = assembled, held
					if len(originals) > 0 {
						address = originals[0].address
						diagEligible = false
					}
				}
			}
			p, parseErr := g.lib.parseTransportPacket(raw)
			if parseErr != nil && !errors.Is(parseErr, errProtected) && !errors.Is(parseErr, errOtherProtocol) {
				var unknown unsupportedHeader
				if errors.As(parseErr, &unknown) {
					if isHostScope(g.config.Scope) {
						counter, _ := g.unknownHeaders.LoadOrStore(byte(unknown), new(atomic.Uint64))
						count := counter.(*atomic.Uint64).Add(1)
						if count == 1 || count&(count-1) == 0 {
							logging.Warnf("WinDivert unsupported IPv6 next-header=%d dropped=%d", unknown, count)
						}
						if diagEnabled {
							diagEligible = false
							g.diag.onPacket(false, false, false, true, false, diagNow()-procStart)
						}
						g.packetDrops.Add(1)
						continue
					}
				} else {
					if diagEnabled {
						diagEligible = false
						g.diag.onPacket(false, false, false, true, false, diagNow()-procStart)
					}
					g.packetDrops.Add(1)
					continue
				}
			}
			needsCsum, rewritten, consumed := false, false, false
			if !g.closing.Load() && parseErr == nil {
				if p.protocol == 6 {
					needsCsum, rewritten, consumed = g.redirectTCP(p, &address, external)
				} else if g.selectedPacket(p, external) {
					consumed = g.queueUDP(p, address, external)
				}
			}
			if consumed {
				if diagEnabled {
					diagEligible = false
					g.diag.onPacket(false, false, true, false, len(originals) > 0, diagNow()-procStart)
				}
				continue
			}
			if !rewritten && len(originals) > 0 {
				if diagEnabled {
					diagEligible = false
					g.diag.onPacket(true, false, false, false, true, diagNow()-procStart)
				}
				for _, original := range originals {
					if diagEnabled {
						diagCopied += uint64(len(original.data))
					}
					if err := emitTo(passthrough, original.data, &original.address, false); err != nil {
						g.setErr(err)
						return
					}
				}
				continue
			}
			targetBatch := passthrough
			if rewritten {
				targetBatch = injected
			}
			if diagEnabled {
				var kind uint8 = 1
				if targetBatch != passthrough {
					kind = 2
				}
				if diagTarget == 0 {
					diagTarget = kind
				} else if diagTarget != kind {
					diagEligible = false
				}
				diagCopied += uint64(len(raw))
				g.diag.onPacket(!rewritten, rewritten, false, false, len(originals) > 0, diagNow()-procStart)
			}
			if err := emitTo(targetBatch, raw, &address, needsCsum); err != nil {
				g.setErr(err)
				return
			}
		}
		// Flush even a single packet immediately; do not wait for the next receive.
		sendStart := diagNow()
		if err := passthrough.flush(); err != nil {
			g.setErr(err)
			return
		}
		if injected != passthrough {
			if err := injected.flush(); err != nil {
				g.setErr(err)
				return
			}
		}
		if diagEnabled {
			g.diag.onBatchDecision(diagEligible && diagTarget != 0, uint64(len(packets)), diagCopied, false, diagNow()-sendStart)
		}
	}
}

func (g *Capture) PacketStats() map[string]any {
	headers := make(map[string]uint64)
	g.unknownHeaders.Range(func(key, value any) bool {
		headers[fmt.Sprint(key)] = value.(*atomic.Uint64).Load()
		return true
	})
	stats := map[string]any{"scope": g.config.Scope, "packet_dropped": g.packetDrops.Load(), "unknown_ipv6_next_headers": headers,
		"recv_batches": g.receivedBatches.Load(), "recv_packets": g.receivedPackets.Load(),
		"send_batches": g.sentBatches.Load(), "send_packets": g.sentPackets.Load()}
	g.diag.addToStats(stats)
	return stats
}

func loopback(ip netip.Addr) netip.Addr {
	if ip.Is4() {
		return netip.MustParseAddr("127.0.0.1")
	}
	return netip.IPv6Loopback()
}

func (g *Capture) redirectTCP(p packet, address *[10]uint64, external bool) (bool, bool, bool) {
	flags := p.data[p.offset+13]
	if p.source.Port() == g.config.Port {
		g.mu.RLock()
		flow := g.reverse[p.target]
		if flow == nil {
			g.mu.RUnlock()
			return false, false, false
		}
		target, source, addr, isExternal := flow.key.target, flow.key.source, flow.address, flow.external
		g.mu.RUnlock()
		g.touchTCP(flow, flags, tcpFINProxy)
		needsCsum := !p.rewriteTCPIncremental(target, source)
		if isExternal {
			*address = externalReplyAddress(source.Addr().Is6())
		} else {
			*address = returnAddress(addr)
		}
		return needsCsum, true, false
	}
	key := flowKey{p.source, p.target}
	syn := flags&(tcpFlagSYN|tcpFlagACK|tcpFlagFIN|tcpFlagRST) == tcpFlagSYN
	sequence := binary.BigEndian.Uint32(p.data[p.offset+4:])

	g.mu.RLock()
	flow := g.tcp[key]
	if flow != nil && !(syn && flow.sequence != sequence) {
		alias, addr, isExternal := flow.alias, flow.address, flow.external
		g.mu.RUnlock()
		g.touchTCP(flow, flags, tcpFINClient)
		local := loopback(p.target.Addr())
		if isExternal {
			*address = loopbackInjectAddress(p.target.Addr().Is6(), g.loopbackIfIdx)
		} else if addr[1]&(1<<18) == 0 {
			local = key.source.Addr()
			*address = returnAddress(addr)
		}
		needsCsum := !p.rewriteTCPIncremental(alias, netip.AddrPortFrom(local, g.config.Port))
		return needsCsum, true, false
	}
	g.mu.RUnlock()

	// Established flows already have an ownership decision. Never enumerate the
	// system connection table for their data/ACK packets or unrelated old flows.
	if flow == nil && !syn {
		return false, false, false
	}
	if !g.selectedPacket(p, external) {
		return false, false, false
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	flow = g.tcp[key]
	if flow != nil && syn && flow.sequence != sequence {
		g.removeTCPFlowLocked(flow)
		flow = nil
	}
	if flow == nil {
		if !syn {
			// A connection established before capture started keeps its original route.
			return false, false, false
		}
		if len(g.tcp) >= g.flowLimit {
			g.flowEvents.tcpFull.Add(1)
			return false, false, g.config.Scope == "application" || isHostScope(g.config.Scope)
		}
		network := "tcp4"
		if p.source.Addr().Is6() {
			network = "tcp6"
		}
		local := loopback(p.source.Addr())
		if !external && address[1]&(1<<18) == 0 {
			local = p.source.Addr()
		}
		reservation, err := net.ListenTCP(network, net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
		if err != nil {
			return false, false, g.config.Scope == "application" || isHostScope(g.config.Scope)
		}
		alias := reservation.Addr().(*net.TCPAddr).AddrPort()
		if !external && address[1]&(1<<18) == 0 {
			alias = netip.AddrPortFrom(p.target.Addr(), alias.Port())
		}
		flow = &tcpFlow{key: key, alias: alias, reservation: reservation, sequence: sequence, address: *address, external: external}
		g.tcp[key], g.reverse[alias] = flow, flow
	}
	now := time.Now()
	flow.touch(now)
	flow.observeClose(flags, tcpFINClient, now)
	local := loopback(p.target.Addr())
	if flow.external {
		*address = loopbackInjectAddress(p.target.Addr().Is6(), g.loopbackIfIdx)
	} else if flow.address[1]&(1<<18) == 0 {
		local = flow.key.source.Addr()
		*address = returnAddress(flow.address)
	}
	needsCsum := !p.rewriteTCPIncremental(flow.alias, netip.AddrPortFrom(local, g.config.Port))
	return needsCsum, true, false
}

func (g *Capture) touchTCP(flow *tcpFlow, flags byte, direction uint8) {
	now := time.Now()
	flow.touch(now)
	if flags&(tcpFlagFIN|tcpFlagRST) != 0 {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.tcp[flow.key] == flow {
			flow.observeClose(flags, direction, now)
		}
	}
}

func (g *Capture) removeTCPFlowLocked(flow *tcpFlow) {
	if g.tcp[flow.key] != flow {
		return
	}
	delete(g.tcp, flow.key)
	if g.reverse[flow.alias] == flow {
		delete(g.reverse, flow.alias)
	}
	flow.reservation.Close()
}

func (g *Capture) selected(p packet) bool {
	return g.selectedPacket(p, false)
}

func (g *Capture) selectedPacket(p packet, external bool) bool {
	dns := g.config.DNSHijack && p.target.Port() == 53
	usable := usableTarget(p.target.Addr())
	if dns && p.target.Addr().IsLinkLocalUnicast() {
		usable = true
	}
	if !usable {
		return false
	}
	if !isHostScope(g.config.Scope) {
		return ownedBy(p, g.config.WindowsApplication)
	}
	// Preserve local services and LAN connections; DNS 53 still goes through the DNS engine.
	if p.target.Port() != 53 && (p.target.Addr().IsPrivate() || p.target.Addr().IsLoopback()) {
		return false
	}
	if external {
		return true
	}
	if selfsocket.Owns(p.source, p.protocol) {
		return false
	}
	return g.selectedPID(p, cachedEndpointPID(p))
}

func (g *Capture) isUpstreamPID(pid uint32) bool {
	owners := g.upstreamPIDs.Load()
	if owners == nil {
		return false
	}
	_, ok := (*owners)[pid]
	return ok
}

func (g *Capture) selectedPID(p packet, pid uint32) bool {
	if pid == windows.GetCurrentProcessId() {
		return false
	}
	if pid == 0 {
		return g.config.DNSHijack && p.protocol == 17 && p.target.Port() == 53
	}
	if g.isUpstreamPID(pid) {
		return false
	}
	if len(g.exclusions) > 0 {
		path := processPath(pid)
		for _, excluded := range g.exclusions {
			if strings.EqualFold(path, filepath.Clean(excluded)) {
				return false
			}
		}
	}
	return true
}

func (g *Capture) AcquireTCP(conn *net.TCPConn) (target, source netip.AddrPort, release func(), err error) {
	peer := conn.RemoteAddr().(*net.TCPAddr).AddrPort()
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing.Load() {
		return netip.AddrPort{}, netip.AddrPort{}, nil, net.ErrClosed
	}
	flow := g.reverse[peer]
	if flow == nil || g.tcp[flow.key] != flow {
		return netip.AddrPort{}, netip.AddrPort{}, nil, errors.New("unknown WinDivert TCP alias")
	}
	if flow.accepted {
		return netip.AddrPort{}, netip.AddrPort{}, nil, errors.New("WinDivert TCP flow already accepted")
	}
	flow.accepted, flow.held = true, true
	return flow.key.target, flow.key.source, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.tcp[flow.key] == flow && g.reverse[peer] == flow && flow.held {
			flow.held = false
			flow.retireAt = time.Now().Add(tcpFlowDrain)
		}
	}, nil
}

func tokenPeer(cookie uint64) netip.AddrPort {
	addr := [16]byte{0xfd}
	binary.BigEndian.PutUint64(addr[8:], cookie)
	return netip.AddrPortFrom(netip.AddrFrom16(addr), 1)
}

func (g *Capture) udpFlowLocked(peer netip.AddrPort) (*udpFlow, error) {
	if g.closing.Load() {
		return nil, net.ErrClosed
	}
	if !peer.Addr().Is6() {
		return nil, errors.New("invalid UDP flow token")
	}
	addr := peer.Addr().As16()
	cookie := binary.BigEndian.Uint64(addr[8:])
	if peer != tokenPeer(cookie) {
		return nil, errors.New("invalid UDP flow token")
	}
	flow := g.tokens[cookie]
	if flow == nil {
		g.flowEvents.expiredTokens.Add(1)
		return nil, errors.New("expired UDP flow token")
	}
	return flow, nil
}

func (g *Capture) AcquireUDP(peer netip.AddrPort) (context.Context, func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	flow, err := g.udpFlowLocked(peer)
	if err != nil {
		return nil, nil, err
	}
	flow.holders++
	released := false
	return g.udpContext, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if !released {
			flow.holders--
			released = true
		}
	}, nil
}

func (g *Capture) queueUDP(p packet, address [10]uint64, external bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	flow := g.udp[p.source]
	if flow == nil {
		if len(g.udp) >= g.flowLimit {
			g.flowEvents.udpFull.Add(1)
			g.drops.Add(1)
			return true
		}
		flow = &udpFlow{source: p.source, cookie: udpTokenSequence.Add(1)}
		g.udp[p.source], g.tokens[flow.cookie] = flow, flow
	}
	flow.lastTarget = p.target
	flow.seen = monotime.Tick(time.Now())
	flow.template = makeUDPHeaderTemplate(p.data, p.source.Addr().Is6())
	flow.address = address
	flow.external = external
	pkt := packetbuf.CopyWithHeadroom(p.data[p.payload:], packetbuf.SOCKS5Headroom)
	select {
	case g.packets <- datagram{buf: pkt, peer: tokenPeer(flow.cookie), target: p.target}:
	default:
		pkt.Release()
		g.drops.Add(1)
	}
	return true
}

func (g *Capture) ReadPacket(data []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-g.packets
	if !ok {
		return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	defer p.buf.Release()
	if p.buf.Len() > len(data) {
		return 0, netip.AddrPort{}, netip.AddrPort{}, errors.New("captured UDP payload too large")
	}
	copied := copy(data, p.buf.Bytes())
	return copied, p.peer, p.target, nil
}

// ReadOwnedPacket receives a captured UDP datagram along with ownership of its pooled buffer.
// The caller becomes the sole owner and must call Release on the returned buffer.
func (g *Capture) ReadOwnedPacket() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-g.packets
	if !ok {
		return packetbuf.Buffer{}, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	return p.buf, p.peer, p.target, nil
}

func (g *Capture) ReplyPacket(peer netip.AddrPort, payload []byte) error {
	return g.ReplyPacketFrom(peer, netip.AddrPort{}, payload)
}

func (g *Capture) ReplyPacketFrom(peer, from netip.AddrPort, payload []byte) error {
	if g.closing.Load() {
		return net.ErrClosed
	}
	if len(payload) > 65507 {
		return errors.New("UDP response too large")
	}
	g.mu.Lock()
	flow, err := g.udpFlowLocked(peer)
	if err != nil {
		g.mu.Unlock()
		return err
	}
	tpl := flow.template
	address, source := returnAddress(flow.address), flow.source
	if flow.external {
		address = externalReplyAddress(source.Addr().Is6())
	}
	if !from.IsValid() {
		from = flow.lastTarget
	}
	flow.seen = monotime.Tick(time.Now())
	g.mu.Unlock()
	buf, err := buildUDPResponse(tpl, from, source, payload)
	if err != nil {
		return err
	}
	defer buf.Release()
	return g.send(buf.Bytes(), &address, true)
}

func resolveInterfaceIndexes(names []string) ([]uint32, error) {
	if len(names) == 0 {
		return nil, nil
	}
	idxs := make([]uint32, 0, len(names))
	for _, name := range names {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return nil, fmt.Errorf("resolve capture interface %q: %w", name, err)
		}
		idxs = append(idxs, uint32(iface.Index))
	}
	return idxs, nil
}

func findLoopbackInterfaceIndex() uint32 {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 && iface.Index > 0 {
			return uint32(iface.Index)
		}
	}
	return 0
}

func usableTarget(ip netip.Addr) bool {
	return !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && ip != netip.MustParseAddr("255.255.255.255")
}

func (g *Capture) reap() {
	defer close(g.reaped)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-g.stop:
			return
		case now := <-ticker.C:
			g.packetDrops.Add(uint64(g.fragments.Expire(now)))
			g.reportFlowSweep(g.reapFlows(now))
		}
	}
}

func (g *Capture) reapFlows(now time.Time) flowSweep {
	tick := monotime.Tick(now)
	g.mu.Lock()
	defer g.mu.Unlock()
	tcpBefore, udpBefore := len(g.tcp), len(g.udp)
	for _, flow := range g.tcp {
		if flow.held {
			continue
		}
		if !flow.retireAt.IsZero() {
			if !now.Before(flow.retireAt) {
				g.removeTCPFlowLocked(flow)
			}
		} else if flow.seen.Age(tick) > 5*time.Minute {
			g.removeTCPFlowLocked(flow)
		}
	}
	for key, flow := range g.udp {
		if flow.holders == 0 && tick-flow.seen > time.Minute {
			delete(g.udp, key)
			delete(g.tokens, flow.cookie)
		}
	}
	tcp, udp := len(g.tcp), len(g.udp)
	return flowSweep{tcp: tcp, udp: udp, removedTCP: tcpBefore - tcp, removedUDP: udpBefore - udp}
}

func (g *Capture) reportFlowSweep(sweep flowSweep) {
	tcpFull := g.flowEvents.tcpFull.Swap(0)
	udpFull := g.flowEvents.udpFull.Swap(0)
	expired := g.flowEvents.expiredTokens.Swap(0)
	if tcpFull != 0 || udpFull != 0 || expired != 0 || sweep.removedTCP != 0 || sweep.removedUDP != 0 {
		logging.Debugf("WinDivert 映射统计 tcp=%d udp=%d capacity=%d tcp_table_full=%d udp_table_full=%d expired_udp_token=%d reaped_tcp=%d reaped_udp=%d",
			sweep.tcp, sweep.udp, g.flowLimit, tcpFull, udpFull, expired, sweep.removedTCP, sweep.removedUDP)
	}
}
