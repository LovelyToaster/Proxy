package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"proxy.local/m0/internal/buildinfo"
	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/ipc"
	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/outbound"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stream"
	"proxy.local/m0/internal/web"
)

var Version = buildinfo.Version

type connection struct {
	ID          uint64         `json:"id"`
	Source      string         `json:"source"`
	Destination netip.AddrPort `json:"destination"`
	Outbound    string         `json:"outbound"`
	Generation  uint64         `json:"generation"`
	Started     time.Time      `json:"started"`
}

type routeSnapshot struct {
	cfg        config.Config
	routes     *routing.Table
	generation uint64
}

type state struct {
	configPath        string
	lifecycle         context.Context
	startedAt         time.Time
	tcpRejected       atomic.Uint64
	tcpRoutingFailed  atomic.Uint64
	tcpPrepareFailed  atomic.Uint64
	tcpDialFailed     atomic.Uint64
	tcpRelayFailed    atomic.Uint64
	lastRejectWarning time.Time
	configSnapshot    *config.Snapshot // guarded by updates
	applyAutostart    func(bool) error
	runtimeDirectory  string
	mu                sync.Mutex
	updates           sync.Mutex
	snap              atomic.Pointer[routeSnapshot]
	cfg               config.Config
	routes            *routing.Table
	generation        uint64
	nextID            uint64
	active            map[uint64]connection
	connected         map[string]uint64
	udp               *session.UDP
	kernelUDPDrops    func() (uint64, error)
	captureUDPDrops   func() (uint64, error)
	captureStats      func() any
	captureGuard      atomic.Pointer[capture.Guard]
	dns               *dnsengine.Engine
	store             geodata.Store
	geo               geodata.Manifest
	geoTimer          chan struct{}
}

func Check(path string) error {
	cfg, table, err := load(path)
	if err != nil {
		return err
	}
	defer table.Close()
	engine, err := dnsengine.Prepare(cfg.DNS, capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive), cfg.Outbounds)
	if err != nil {
		return err
	}
	return engine.Close()
}

func load(path string) (config.Config, *routing.Table, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return cfg, nil, err
	}
	manifest, err := geodata.ForConfig(path).Read()
	if err != nil {
		return cfg, nil, err
	}
	cfg = geodata.ForConfig(path).Apply(cfg, manifest)
	table, err := routing.Open(cfg.Routing)
	return cfg, table, err
}

func Serve(parent context.Context, path, directory string) error {
	return ServeReady(parent, path, directory, nil)
}

func ServeReady(parent context.Context, path, directory string, ready func()) error {
	return ServeReadyManaged(parent, path, directory, ready, nil)
}

func ServeReadyManaged(parent context.Context, path, directory string, ready func(), apply func(bool) error) error {
	previous := log.Writer()
	previousOutput := logging.Default.Output()
	if apply != nil {
		logging.SetOutput(nil)
	} else {
		logging.SetOutput(previous)
	}
	log.SetOutput(logging.Default.StdBridgeWriter(slog.LevelInfo))
	defer func() {
		log.SetOutput(previous)
		logging.SetOutput(previousOutput)
	}()
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return err
	}
	source, err := config.ReadSnapshot(path, nil)
	if err != nil {
		return err
	}
	cfg := source.Config
	_, _ = logging.SetConfiguredLevel(cfg.Log)
	if apply != nil {
		if err := apply(cfg.Service.Autostart); err != nil {
			return err
		}
	}
	store := geodata.ForConfig(path)
	manifest, err := store.Read()
	if err != nil {
		return err
	}
	effective := store.Apply(cfg, manifest)
	routes, err := routing.Open(effective.Routing)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	state := &state{lifecycle: ctx, startedAt: time.Now(), cfg: cfg, routes: routes, generation: 1, active: make(map[uint64]connection), connected: make(map[string]uint64), store: store, geo: manifest, geoTimer: make(chan struct{}, 1)}
	state.snap.Store(&routeSnapshot{cfg: cfg, routes: routes, generation: 1})
	state.runtimeDirectory = directory
	state.configPath = path
	state.configSnapshot = source
	state.applyAutostart = apply
	state.udp = session.NewUDP(state.resolveUDP)
	defer state.udp.Close()
	defer func() { state.routes.Close() }()
	state.dns, err = dnsengine.New(effective.DNS, capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive), effective.Outbounds)
	if err != nil {
		return err
	}
	defer state.dns.Close()

	control, err := ipc.Listen(directory, cfg.Service.StatusGroup)
	if err != nil {
		return err
	}
	store.Prune(manifest)
	status, err := ipc.ListenStatus(directory, cfg.Service.StatusGroup)
	if err != nil {
		control.Close()
		return err
	}
	closeControl := func() {
		if status != nil {
			status.Close()
		}
		control.Close()
	}
	listeners, err := openListeners(cfg)
	if err != nil {
		closeControl()
		return err
	}
	packets, err := openPackets(cfg)
	if err != nil {
		closeListeners(listeners)
		closeControl()
		return err
	}
	if err := parent.Err(); err != nil {
		closeListeners(listeners)
		closePackets(packets)
		closeControl()
		return err
	}

	var webServer *web.Server
	if cfg.Web.Enabled && cfg.Web.Listen != "" {
		var err error
		webServer, err = web.New(cfg.Web.Listen, state, state.startedAt)
		if err != nil {
			closeListeners(listeners)
			closePackets(packets)
			closeControl()
			return fmt.Errorf("web dashboard: %w", err)
		}
		logging.Infof("web dashboard listening on http://%s", webServer.Addr().String())
		defer webServer.Close()
	}

	if err := capture.CheckDNSHijackPort(cfg.Capture); err != nil {
		closeListeners(listeners)
		closePackets(packets)
		closeControl()
		return err
	}

	dnsServers, err := state.dns.Start()
	if err != nil {
		closeListeners(listeners)
		closePackets(packets)
		closeControl()
		return err
	}
	defer dnsServers.Close()

	guard, err := capture.StartResolved(cfg.Capture, directory, state.dns.Dialer(capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive)).Resolver, cfg.Outbounds)
	if err != nil {
		closeListeners(listeners)
		closePackets(packets)
		closeControl()
		return err
	}
	capture.BindGuard(listeners, guard)
	state.captureGuard.Store(guard)
	state.captureStats = capture.GuardStats(guard)
	if packet := capture.GuardPackets(guard, cfg.Capture); packet != nil {
		packets = append(packets, packet)
		state.kernelUDPDrops = packet.KernelDrops
		state.captureUDPDrops = packet.CaptureDrops
	}

	if webServer != nil {
		go func() {
			if err := webServer.Serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logging.Errorf("web server error: %v", err)
			}
		}()
	}
	geoDone := make(chan struct{})
	go func() { defer close(geoDone); state.autoGeo(ctx) }()
	sessions, closeSessions := context.WithCancel(context.Background())
	defer closeSessions()
	var acceptors, connections sync.WaitGroup
	failure := make(chan error, 1)
	for _, listener := range listeners {
		acceptors.Go(func() {
			if err := state.serveTCP(sessions, listener, &connections); !errors.Is(err, net.ErrClosed) {
				select {
				case failure <- err:
				default:
				}
			}
		})
	}
	for _, listener := range packets {
		acceptors.Go(func() {
			if err := state.udp.Serve(listener, state.interceptDNS(listener)); !errors.Is(err, net.ErrClosed) {
				select {
				case failure <- err:
				default:
				}
			}
		})
	}
	var ipcWorkers sync.WaitGroup
	ipcWorkers.Go(func() { state.serveIPC(ctx, control, path, cancel, false) })
	if status != nil {
		ipcWorkers.Go(func() { state.serveIPC(ctx, status, path, cancel, true) })
	}
	logging.Infof("proxyd ready (capture=%s, capture_state=%s, log=%s)", cfg.Capture.Mode, guard.State(), cfg.Log)
	if ready != nil {
		ready()
	}
	var guardDone <-chan struct{}
	if guard != nil {
		guardDone = guard.Done()
	}
	select {
	case <-ctx.Done():
	case err = <-failure:
	case err = <-dnsServers.Failure():
	case <-guardDone:
		err = errors.New("capture guard exited unexpectedly")
	}
	cancel()
	if webServer != nil {
		webServer.Close()
	}
	// Remove kernel capture before closing the listeners and draining streams.
	if guard != nil {
		err = errors.Join(err, guard.Close())
	}
	closeListeners(listeners)
	closePackets(packets)
	closeControl()
	acceptors.Wait()
	drained := make(chan struct{})
	go func() { connections.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(3 * time.Second):
		closeSessions()
		<-drained
	}
	ipcWorkers.Wait()
	<-geoDone
	state.updates.Lock()
	state.updates.Unlock()
	return err
}

func openListeners(cfg config.Config) ([]capture.Listener, error) {
	ka := cfg.Network.TCPKeepAlive
	listeners, err := capture.Listen(cfg.Capture, ka)
	if err != nil {
		return nil, err
	}
	var lc net.ListenConfig
	ka.ApplyToListenConfig(&lc)
	for _, item := range cfg.Listeners {
		if item.Network != "tcp" {
			continue
		}
		listener, err := lc.Listen(context.Background(), "tcp", item.Address.String())
		if err != nil {
			closeListeners(listeners)
			return nil, err
		}
		listeners = append(listeners, capture.Listener{
			Listener:    listener,
			KeepAlive:   ka,
			Destination: func(*net.TCPConn) (netip.AddrPort, error) { return item.Target, nil },
		})
	}
	return listeners, nil
}

func openPackets(cfg config.Config) ([]*capture.PacketListener, error) {
	listeners, err := capture.ListenUDP(cfg.Capture)
	if err != nil {
		return nil, err
	}
	for _, item := range cfg.Listeners {
		if item.Network != "udp" {
			continue
		}
		listener, err := capture.ListenExplicitUDP(item.Address, item.Target)
		if err != nil {
			closePackets(listeners)
			return nil, err
		}
		listeners = append(listeners, listener)
	}
	return listeners, nil
}

func closePackets(listeners []*capture.PacketListener) {
	for _, listener := range listeners {
		listener.Close()
	}
}

func (s *state) interceptDNS(listener *capture.PacketListener) func([]byte, netip.AddrPort, netip.AddrPort) bool {
	if s.dns == nil || !listener.Transparent {
		return nil
	}
	return func(packet []byte, peer, target netip.AddrPort) bool {
		if target.Port() != 53 {
			return false
		}
		s.dns.SubmitPacket(packet, func(answer []byte) error {
			reply, err := listener.Reply(peer, target)
			if err != nil {
				logging.Warnf("DNS hijack reply socket for %s -> %s failed: %v", peer, target, err)
				return err
			}
			defer reply.Close()
			if err := reply.Write(answer); err != nil {
				logging.Warnf("DNS hijack reply write to %s (as %s) failed: %v", peer, target, err)
				return err
			}
			return nil
		})
		return true
	}
}

func (s *state) snapshot() routeSnapshot {
	if ptr := s.snap.Load(); ptr != nil {
		return *ptr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return routeSnapshot{cfg: s.cfg, routes: s.routes, generation: s.generation}
}

func (s *state) resolveUDP(target netip.AddrPort) (session.Route, error) {
	snap := s.snapshot()
	name, err := snap.routes.Select(target, "udp")
	if err != nil {
		return session.Route{}, err
	}
	selected := name
	proxy := snap.cfg.Outbounds[name]
	if proxy.Type == "http" && proxy.UDPFallback != "" {
		name = proxy.UDPFallback
		proxy = snap.cfg.Outbounds[name]
	}
	return session.Route{Selected: selected, Generation: snap.generation, Name: name, Outbound: proxy,
		Dialer: s.dns.Dialer(capture.Dialer(snap.cfg.Capture, snap.cfg.Network.TCPKeepAlive)), Network: snap.cfg.Network}, nil
}

func closeListeners(listeners []capture.Listener) {
	for _, listener := range listeners {
		listener.Close()
	}
}

func (s *state) serveTCP(ctx context.Context, listener capture.Listener, workers *sync.WaitGroup) error {
	for {
		in, err := listener.Accept()
		if err != nil {
			return err
		}
		tcp := in.(*net.TCPConn)
		target, err := listener.Destination(tcp)
		if err != nil {
			tcp.Close()
			s.tcpRoutingFailed.Add(1)
			logging.Warnf("TCP destination: %v", err)
			continue
		}

		snap := s.snapshot()
		if !snap.cfg.Network.TCPKeepAlive.Equal(listener.KeepAlive) {
			if err := snap.cfg.Network.TCPKeepAlive.ApplyToConn(tcp); err != nil {
				logging.Warnf("TCP keepalive: %v", err)
			}
		}
		isDNS := listener.Transparent && target.Port() == 53 && s.dns != nil
		name := "dns"
		if !isDNS {
			name, err = snap.routes.Select(target, "tcp")
		}
		if err != nil {
			tcp.Close()
			s.tcpRoutingFailed.Add(1)
			logging.Warnf("TCP routing: %v", err)
			continue
		}
		proxy := snap.cfg.Outbounds[name]
		network := snap.cfg.Network
		dialer := s.dns.Dialer(capture.Dialer(snap.cfg.Capture, network.TCPKeepAlive))
		source := tcp.RemoteAddr().String()
		if listener.Source != nil {
			if src, err := listener.Source(tcp); err == nil && src.IsValid() {
				source = src.String()
			}
		}
		logging.Debugf("TCP accept %s -> %s via %s", source, target, name)

		s.mu.Lock()
		if len(s.active) >= snap.cfg.Network.MaxConnections {
			s.tcpRejected.Add(1)
			now := time.Now()
			warn := now.Sub(s.lastRejectWarning) >= time.Second
			if warn {
				s.lastRejectWarning = now
			}
			s.mu.Unlock()
			tcp.Close()
			if warn {
				logging.Warnf("TCP connection limit reached (max=%d)", snap.cfg.Network.MaxConnections)
			}
			continue
		}
		s.nextID++
		id := s.nextID
		s.active[id] = connection{id, source, target, name, snap.generation, time.Now()}
		s.mu.Unlock()

		workers.Go(func() {
			defer tcp.Close()
			defer func() { s.mu.Lock(); delete(s.active, id); s.mu.Unlock() }()
			stopClient := context.AfterFunc(ctx, func() { tcp.Close() })
			defer stopClient()
			if isDNS {
				s.dns.HandleStream(tcp)
				return
			}
			if listener.PrepareDialer != nil {
				var err error
				dialer, err = listener.PrepareDialer(tcp, dialer)
				if err != nil {
					if ctx.Err() == nil {
						s.tcpPrepareFailed.Add(1)
						logging.Warnf("TCP redirect records: %v", err)
					}
					return
				}
			}
			upstream, dialedTarget, err := s.dialTCPOutbound(ctx, dialer, name, proxy, target, network)
			if err != nil {
				if ctx.Err() == nil {
					s.tcpDialFailed.Add(1)
					logging.Warnf("TCP dial %s via %s: %v", target, name, err)
				}
				return
			}
			if dialedTarget != target {
				logging.Debugf("TCP dial %s fell back to %s via %s", target, dialedTarget, name)
			}
			defer upstream.Close()
			stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
			defer stopUpstream()
			s.mu.Lock()
			s.connected[name]++
			s.mu.Unlock()
			if err := stream.Relay(tcp, upstream, network.IdleTimeout); err != nil && ctx.Err() == nil {
				s.tcpRelayFailed.Add(1)
				logging.Warnf("TCP relay %s via %s: %v", target, name, err)
			}
		})
	}
}

func (s *state) dialTCPOutbound(
	ctx context.Context,
	dialer net.Dialer,
	routeName string,
	proxy config.Outbound,
	target netip.AddrPort,
	network config.Network,
) (stream.Conn, netip.AddrPort, error) {
	if proxy.Type != "direct" || !network.IsIPv6FallbackEnabled() || s.dns == nil {
		conn, err := outbound.Dial(ctx, dialer, proxy, target, network.ConnectTimeout)
		return conn, target, err
	}
	addr := target.Addr().Unmap()
	if !addr.IsValid() || !addr.Is6() {
		conn, err := outbound.Dial(ctx, dialer, proxy, target, network.ConnectTimeout)
		return conn, target, err
	}

	deadline := time.Now().Add(network.ConnectTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	lookupCtx, cancelLookup := context.WithDeadline(ctx, deadline)
	candIPs := s.dns.FallbackIPv4s(lookupCtx, addr)
	cancelLookup()

	var fallbacks []netip.AddrPort
	if len(candIPs) > 0 {
		routes := s.snapshot().routes
		for _, v4 := range candIPs {
			cand := netip.AddrPortFrom(v4, target.Port())
			if routes != nil {
				if candRoute, err := routes.Select(cand, "tcp"); err != nil || candRoute != routeName {
					continue
				}
			}
			fallbacks = append(fallbacks, cand)
		}
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, netip.AddrPort{}, context.DeadlineExceeded
	}
	return outbound.DialWithFallback(ctx, dialer, proxy, target, fallbacks, network.EffectiveIPv6FallbackDelay(), remaining)
}

func (s *state) serveIPC(ctx context.Context, listener net.Listener, path string, stop func(), readOnly bool) {
	reading := make(chan struct{}, 32)
	queries := make(chan struct{}, 16)
	updates := make(chan struct{}, 4)
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case reading <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		workers.Go(func() {
			defer conn.Close()
			readingHeld := true
			defer func() {
				if readingHeld {
					<-reading
				}
			}()
			stopConn := context.AfterFunc(ctx, func() { conn.Close() })
			defer stopConn()
			request, err := ipc.Read(conn)
			if err == nil && readOnly && !ipc.ReadOnly(request.Command) {
				err = errors.New("command requires the private management endpoint")
			}
			if err != nil {
				ipc.Send(conn, nil, err)
				return
			}
			if request.Command == "stop" {
				_ = ipc.Send(conn, map[string]string{"state": "stopping"}, nil)
				stop()
				return
			}
			slots := queries
			switch request.Command {
			case "reload", "geo-update", "dns-flush":
				slots = updates
			}
			select {
			case slots <- struct{}{}:
				<-reading
				readingHeld = false
				defer func() { <-slots }()
			default:
				ipc.Send(conn, nil, ipc.ErrBusy)
				return
			}
			if ctx.Err() == nil {
				result, err := s.handle(ctx, request.Command, path)
				ipc.Send(conn, result, err)
			}
		})
	}
}

func (s *state) handle(ctx context.Context, command, path string) (any, error) {
	if strings.HasPrefix(command, "logs:") {
		after, err := strconv.ParseUint(strings.TrimPrefix(command, "logs:"), 10, 64)
		if err != nil {
			return nil, err
		}
		return logbuffer.Default.Read(after), nil
	}
	switch command {
	case "geo-status":
		return s.geoStatus(), nil
	case "geo-update":
		return s.updateGeo(ctx)
	case "dns-status":
		return s.dns.Status(), nil
	case "dns-flush":
		return map[string]bool{"flushed": true}, s.dns.Flush()
	}
	if command == "reload" {
		generation, err := s.reload(path)
		return map[string]uint64{"generation": generation}, err
	}
	var udp session.Stats
	if command == "status" {
		udp = s.udpStats()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch command {
	case "status":
		connected := make(map[string]uint64, len(s.connected))
		for name, count := range s.connected {
			connected[name] = count
		}
		result := map[string]any{"state": "running", "generation": s.generation, "capture": s.cfg.Capture.Mode, "capture_state": s.captureState(s.cfg.Capture.Mode), "active_tcp": len(s.active), "connected": connected, "udp": udp, "tcp": s.tcpStats()}
		if s.captureStats != nil {
			result["capture_stats"] = s.captureStats()
		}
		return result, nil
	case "connections":
		items := make([]connection, 0, len(s.active))
		for _, item := range s.active {
			items = append(items, item)
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
		return items, nil
	case "stop":
		return map[string]string{"state": "stopping"}, nil
	default:
		return nil, fmt.Errorf("unknown IPC command %q", command)
	}
}

func (s *state) Overview() (web.OverviewData, error) {
	s.mu.Lock()
	connected := make(map[string]uint64, len(s.connected))
	for k, v := range s.connected {
		connected[k] = v
	}
	activeSnap := make([]connection, 0, len(s.active))
	for _, item := range s.active {
		activeSnap = append(activeSnap, item)
	}
	generation := s.generation
	captureCfg := s.cfg.Capture
	maxTCP := s.cfg.Network.MaxConnections
	dnsMaxEntries := s.cfg.DNS.Cache.MaxEntries
	dnsEngine := s.dns
	s.mu.Unlock()

	now := time.Now()
	activeConns := make([]web.ActiveConn, 0, len(activeSnap))
	for _, item := range activeSnap {
		activeConns = append(activeConns, web.ActiveConn{
			ID:          item.ID,
			Source:      item.Source,
			Destination: item.Destination.String(),
			Outbound:    item.Outbound,
			Duration:    web.FormatDurationChinese(now.Sub(item.Started)),
		})
	}
	sort.Slice(activeConns, func(i, j int) bool { return activeConns[i].ID < activeConns[j].ID })

	udp := s.udpStats()

	driver := captureCfg.Mode
	if driver == "" || driver == "off" {
		driver = "未启用"
	} else {
		switch strings.ToLower(driver) {
		case "windivert":
			driver = "WinDivert"
		case "tproxy":
			driver = "TPROXY"
		case "redirect":
			driver = "Redirect"
		}
	}

	dnsOverview := web.DNSOverview{Enabled: dnsEngine != nil}
	if dnsEngine != nil {
		dnsStat := dnsEngine.Status()
		dnsOverview.Queries = dnsStat.Queries
		dnsOverview.CacheHits = dnsStat.CacheHits
		dnsOverview.StaleHits = dnsStat.StaleHits
		if dnsStat.CacheHits >= dnsStat.StaleHits {
			dnsOverview.FreshHits = dnsStat.CacheHits - dnsStat.StaleHits
		}
		dnsOverview.Failures = dnsStat.Failures
		dnsOverview.Fallbacks = dnsStat.Fallbacks
		dnsOverview.UncacheableQueries = dnsStat.UncacheableQueries
		dnsOverview.UncacheableResponses = dnsStat.UncacheableResponses
		dnsOverview.NegativeNoSOA = dnsStat.NegativeNoSOA
		dnsOverview.SystemBypass = dnsStat.SystemBypass
		dnsOverview.Cached = dnsStat.Cached
		dnsOverview.MaxEntries = dnsMaxEntries
		if dnsOverview.MaxEntries == 0 {
			dnsOverview.MaxEntries = 4096
		}
		totalResolved := dnsStat.CacheHits + dnsStat.Failures
		if dnsStat.Queries > totalResolved {
			dnsOverview.OtherQueries = dnsStat.Queries - totalResolved
		}
		if dnsStat.Queries > 0 {
			hitRate := float64(dnsStat.CacheHits) / float64(dnsStat.Queries) * 100.0
			dnsOverview.HitRate = fmt.Sprintf("%.1f%%", hitRate)
		} else {
			dnsOverview.HitRate = "0%"
		}
		dnsOverview.Latency = web.DNSLatency{
			OverallMs:  dnsStat.Latency.OverallMs,
			FreshMs:    dnsStat.Latency.FreshMs,
			StaleMs:    dnsStat.Latency.StaleMs,
			UpstreamMs: dnsStat.Latency.UpstreamMs,
			FailureMs:  dnsStat.Latency.FailureMs,
		}
		dnsOverview.UpstreamRequests = dnsStat.UpstreamRequests
	}

	return web.OverviewData{
		Driver:       driver,
		CaptureState: s.captureState(captureCfg.Mode),
		Scope:        web.ScopeText(captureCfg.Scope, captureCfg.Mode, captureCfg.IPv4, captureCfg.IPv6),
		Generation:   generation,
		ActiveTCP:    len(activeSnap),
		MaxTCP:       maxTCP,
		Connected:    connected,
		ActiveConns:  activeConns,
		UDPStats:     udp,
		DNSStats:     dnsOverview,
	}, nil
}

func (s *state) tcpStats() web.TCPErrors {
	return web.TCPErrors{
		LimitRejected: s.tcpRejected.Load(), RoutingFailed: s.tcpRoutingFailed.Load(),
		PrepareFailed: s.tcpPrepareFailed.Load(), DialFailed: s.tcpDialFailed.Load(), RelayFailed: s.tcpRelayFailed.Load(),
	}
}

func (s *state) udpStats() session.Stats {
	udp := s.udp.Stats()
	if s.kernelUDPDrops != nil {
		if drops, err := s.kernelUDPDrops(); err == nil {
			udp.KernelDropped = &drops
		}
	}
	if s.captureUDPDrops != nil {
		if drops, err := s.captureUDPDrops(); err == nil {
			udp.CaptureDropped = &drops
		}
	}
	return udp
}

func (s *state) Errors() (web.ErrorsData, error) {
	dns := s.dns.Status()
	udp := s.udpStats()
	return web.ErrorsData{
		StartedAt: s.startedAt, SampledAt: time.Now(),
		TCP: s.tcpStats(), DNSEnabled: dns.Enabled, DNSFailures: dns.Failures,
		UDP: web.UDPErrors{
			Drops: udp.Drops, Failures: udp.Failures, Dropped: udp.Dropped,
			PendingBytes: udp.PendingBytes, PendingLimit: udp.PendingLimit,
			KernelDropped: udp.KernelDropped, CaptureDropped: udp.CaptureDropped,
		},
	}, nil
}

func (s *state) captureState(mode string) string {
	guard := s.captureGuard.Load()
	if guard == nil && mode != "" && mode != "off" {
		return capture.StateWaitingUpstream
	}
	return guard.State()
}

func (s *state) Logs(after uint64) logbuffer.Snapshot {
	return logbuffer.Default.Read(after)
}

func (s *state) LogLevel() logging.LevelStatus {
	return logging.Status()
}

func (s *state) SetLogLevel(level string) (logging.LevelStatus, error) {
	status, err := logging.SetTemporaryLevel(level)
	if err != nil {
		return status, err
	}
	logging.Infof("log level updated: configured=%s current=%s temporary=%v", status.Configured, status.Current, status.Temporary)
	return status, nil
}

func (s *state) FlushDNS() error {
	if s.dns == nil {
		return errors.New("DNS is disabled")
	}
	if err := s.dns.Flush(); err != nil {
		return errors.New("内存缓存已清空，磁盘缓存删除失败，请检查文件权限或占用情况")
	}
	return nil
}

func (s *state) Reload() error {
	_, err := s.reload(s.configPath)
	var restart restartRequired
	if err != nil && !errors.As(err, &restart) {
		return errors.New("重载失败，请执行 proxy config check 检查配置，并查看服务日志")
	}
	return err
}
