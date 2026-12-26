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
	"proxy.local/m0/internal/stats"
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
	dialer     net.Dialer
	udpPlans   map[string]*session.Route
	udpKeyMode routing.UDPKeyMode
	udpFixed   *session.Route
	useUDPL2   bool
}

type state struct {
	configPath             string
	lifecycle              context.Context
	startedAt              time.Time
	tcpRejected            atomic.Uint64
	tcpRoutingFailed       atomic.Uint64
	tcpPrepareFailed       atomic.Uint64
	tcpDialFailed          atomic.Uint64
	tcpRelayFailed         atomic.Uint64
	tcpIPv4                atomic.Uint64
	tcpIPv6                atomic.Uint64
	ipv6Attempts           atomic.Uint64
	ipv6Fallbacks          atomic.Uint64
	lastRejectWarning      time.Time
	configSnapshot         *config.Snapshot // guarded by updates
	applyAutostart         func(bool) error
	runtimeDirectory       string
	mu                     sync.Mutex
	updates                sync.Mutex
	snap                   atomic.Pointer[routeSnapshot]
	cfg                    config.Config
	routes                 *routing.Table
	generation             uint64
	nextID                 uint64
	active                 map[uint64]connection
	connected              map[string]uint64
	tcpOutboundFailed      map[string]uint64
	tcpOutboundRelayFailed map[string]uint64
	udp                    *session.UDP
	kernelUDPDrops         func() (uint64, error)
	captureUDPDrops        func() (uint64, error)
	captureStats           func() any
	captureGuard           atomic.Pointer[capture.Guard]
	dns                    *dnsengine.Engine
	statsStore             *stats.Store
	statsTimer             chan struct{}
	store                  geodata.Store
	geo                    geodata.Manifest
	geoTimer               chan struct{}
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
	state := &state{
		lifecycle:              ctx,
		startedAt:              time.Now(),
		cfg:                    cfg,
		routes:                 routes,
		generation:             1,
		active:                 make(map[uint64]connection),
		connected:              make(map[string]uint64),
		tcpOutboundFailed:      make(map[string]uint64),
		tcpOutboundRelayFailed: make(map[string]uint64),
		statsTimer:             make(chan struct{}, 1),
		store:                  store,
		geo:                    manifest,
		geoTimer:               make(chan struct{}, 1),
	}
	if cfg.Stats.IsEnabled() {
		state.statsStore = stats.NewStore(stats.Options{
			StartedAt:      state.startedAt,
			RetentionDays:  cfg.Stats.Persist.RetentionDays,
			PersistEnabled: cfg.Stats.Persist.IsEnabled(),
			PersistFile:    cfg.Stats.Persist.File,
			SyncInterval:   cfg.Stats.Persist.SyncInterval,
		})
		if err := state.statsStore.Load(state.startedAt); err != nil {
			logging.Warnf("stats persistence: load failed: %v", err)
		}
	}
	state.runtimeDirectory = directory
	state.configPath = path
	state.configSnapshot = source
	state.applyAutostart = apply
	defer func() { state.routes.Close() }()
	state.dns, err = dnsengine.New(effective.DNS, capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive), effective.Outbounds)
	if err != nil {
		return err
	}
	defer state.dns.Close()
	state.snap.Store(state.buildRouteSnapshot(cfg, routes, 1))
	state.udp = session.NewUDPWithLookup(state.newUDPLookup)
	if state.statsStore != nil {
		state.udp.SetActiveObserver(state.statsStore.ObserveUDPActive)
	}
	defer state.udp.Close()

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
	statsDone := make(chan struct{})
	go func() { defer close(statsDone); state.autoStats(ctx) }()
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
	<-statsDone
	if state.statsStore != nil {
		now := time.Now()
		state.statsStore.Collect(now, state.statsSnapshot())
		if saveErr := state.statsStore.Save(now); saveErr != nil {
			logging.Warnf("stats persistence: save failed: %v", saveErr)
		}
	}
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
		flow, err := listener.BindUDP(peer)
		if err != nil {
			logging.Warnf("DNS hijack flow for %s -> %s unavailable: %v", peer, target, err)
			return true
		}
		var release func()
		if flow != nil {
			release = flow.Release
		}
		s.dns.SubmitPacket(packet, func(answer []byte) error {
			reply, err := listener.UDPReply(flow, peer, target)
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
		}, release)
		return true
	}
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
		flow, err := listener.AcceptedTCP(tcp)
		if err != nil {
			tcp.Close()
			s.tcpRoutingFailed.Add(1)
			logging.Warnf("TCP destination: %v", err)
			continue
		}
		target := flow.Target
		closeTCP := func() {
			tcp.Close()
			if flow.Release != nil {
				flow.Release()
			}
		}

		snap := s.loadSnapshot()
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
			closeTCP()
			s.tcpRoutingFailed.Add(1)
			logging.Warnf("TCP routing: %v", err)
			continue
		}
		network := snap.cfg.Network
		source := tcp.RemoteAddr().String()
		if flow.Source.IsValid() {
			source = flow.Source.String()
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
			closeTCP()
			if warn {
				logging.Warnf("TCP connection limit reached (max=%d)", snap.cfg.Network.MaxConnections)
			}
			continue
		}
		s.nextID++
		id := s.nextID
		s.active[id] = connection{id, source, target, name, snap.generation, time.Now()}
		if s.statsStore != nil {
			s.statsStore.ObserveTCPActive(len(s.active))
		}
		s.mu.Unlock()

		workers.Go(func() {
			defer closeTCP()
			defer func() {
				s.mu.Lock()
				delete(s.active, id)
				if s.statsStore != nil {
					s.statsStore.ObserveTCPActive(len(s.active))
				}
				s.mu.Unlock()
			}()
			stopClient := context.AfterFunc(ctx, func() { tcp.Close() })
			defer stopClient()
			if isDNS {
				s.dns.HandleStream(tcp)
				return
			}
			dialer := snap.dialer
			if listener.PrepareDialer != nil {
				var err error
				dialer, err = listener.PrepareDialer(tcp, dialer)
				if err != nil {
					if ctx.Err() == nil {
						s.tcpPrepareFailed.Add(1)
						s.mu.Lock()
						if s.tcpOutboundFailed == nil {
							s.tcpOutboundFailed = make(map[string]uint64)
						}
						s.tcpOutboundFailed[name]++
						s.mu.Unlock()
						logging.Warnf("TCP redirect records: %v", err)
					}
					return
				}
			}
			upstream, dialedTarget, err := s.dialTCPOutbound(ctx, snap, dialer, name, target)
			if err != nil {
				if ctx.Err() == nil {
					s.tcpDialFailed.Add(1)
					s.mu.Lock()
					if s.tcpOutboundFailed == nil {
						s.tcpOutboundFailed = make(map[string]uint64)
					}
					s.tcpOutboundFailed[name]++
					s.mu.Unlock()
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
			if dialedTarget.Addr().Unmap().Is6() {
				s.tcpIPv6.Add(1)
			} else {
				s.tcpIPv4.Add(1)
			}
			if err := stream.Relay(tcp, upstream, network.IdleTimeout); err != nil && ctx.Err() == nil {
				s.tcpRelayFailed.Add(1)
				s.mu.Lock()
				if s.tcpOutboundRelayFailed == nil {
					s.tcpOutboundRelayFailed = make(map[string]uint64)
				}
				s.tcpOutboundRelayFailed[name]++
				s.mu.Unlock()
				logging.Warnf("TCP relay %s via %s: %v", target, name, err)
			}
		})
	}
}

func (s *state) dialTCPOutbound(
	ctx context.Context,
	snap *routeSnapshot,
	dialer net.Dialer,
	routeName string,
	target netip.AddrPort,
) (stream.Conn, netip.AddrPort, error) {
	proxy, network := snap.cfg.Outbounds[routeName], snap.cfg.Network
	if proxy.Type != "direct" || !network.IsIPv6FallbackEnabled() || s.dns == nil {
		conn, err := outbound.Dial(ctx, dialer, proxy, target, network.ConnectTimeout)
		return conn, target, err
	}
	addr := target.Addr().Unmap()
	if !addr.IsValid() || !addr.Is6() {
		conn, err := outbound.Dial(ctx, dialer, proxy, target, network.ConnectTimeout)
		return conn, target, err
	}

	s.ipv6Attempts.Add(1)
	deadline := time.Now().Add(network.ConnectTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	lookupCtx, cancelLookup := context.WithDeadline(ctx, deadline)
	candIPs := s.dns.FallbackIPv4s(lookupCtx, addr, snap.dialer.Resolver)
	cancelLookup()

	var fallbacks []netip.AddrPort
	for _, v4 := range candIPs {
		cand := netip.AddrPortFrom(v4, target.Port())
		if candRoute, err := snap.routes.Select(cand, "tcp"); err != nil || candRoute != routeName {
			continue
		}
		fallbacks = append(fallbacks, cand)
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return nil, netip.AddrPort{}, context.DeadlineExceeded
	}
	conn, dialedTarget, err := outbound.DialWithFallback(ctx, dialer, proxy, target, fallbacks, network.EffectiveIPv6FallbackDelay(), remaining)
	if err == nil && dialedTarget != target && dialedTarget.Addr().Unmap().Is4() {
		s.ipv6Fallbacks.Add(1)
	}
	return conn, dialedTarget, err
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
	if strings.HasPrefix(command, "stats:") {
		return s.Stats(strings.TrimPrefix(command, "stats:"))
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
	rep, err := s.Stats(stats.Range24H)
	if err != nil {
		return web.OverviewData{}, err
	}

	s.mu.Lock()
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

	summary := rep.Summary
	connected := make(map[string]uint64, len(summary.Outbounds))
	udpOpened := make(map[string]uint64, len(summary.Outbounds))
	for _, ob := range summary.Outbounds {
		if total := ob.TCP + ob.UDP; total > 0 {
			connected[ob.Name] = total
		}
		if ob.UDP > 0 {
			udpOpened[ob.Name] = ob.UDP
		}
	}

	udpLive := s.udp.Stats()
	udp := session.Stats{
		Drops: session.Drops{
			InvalidInput: summary.UDP.Drops.InvalidInput,
			NoRoute:      summary.UDP.Drops.NoRoute,
			SessionLimit: summary.UDP.Drops.SessionLimit,
			QueueFull:    summary.UDP.Drops.QueueFull,
			Budget:       summary.UDP.Drops.Budget,
			SessionExit:  summary.UDP.Drops.SessionExit,
		},
		Failures: session.Failures{
			Open:       summary.UDP.Failures.Open,
			ReplySetup: summary.UDP.Failures.ReplySetup,
			Send:       summary.UDP.Failures.Send,
			Receive:    summary.UDP.Failures.Receive,
			ReplyWrite: summary.UDP.Failures.ReplyWrite,
		},
		PendingBytes:   summary.UDP.PendingBytes,
		PendingLimit:   summary.UDP.PendingLimit,
		BudgetDropped:  summary.UDP.Drops.Budget,
		Active:         udpLive.Active,
		Dropped:        summary.UDP.Dropped,
		Failed:         summary.UDP.FailuresTotal,
		Opened:         udpOpened,
		KernelDropped:  summary.UDP.KernelDropped,
		CaptureDropped: summary.UDP.CaptureDropped,
	}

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

	dnsOverview := web.DNSOverview{Enabled: summary.DNS.Enabled}
	if summary.DNS.Enabled || dnsEngine != nil {
		dnsOverview.Enabled = true
		dnsOverview.Queries = summary.DNS.Queries
		dnsOverview.CacheHits = summary.DNS.CacheHits
		dnsOverview.StaleHits = summary.DNS.StaleHits
		dnsOverview.FreshHits = summary.DNS.FreshHits
		dnsOverview.Failures = summary.DNS.Failures
		dnsOverview.Fallbacks = summary.DNS.Fallbacks
		dnsOverview.UncacheableQueries = summary.DNS.UncacheableQueries
		dnsOverview.UncacheableResponses = summary.DNS.UncacheableResponses
		dnsOverview.NegativeNoSOA = summary.DNS.NegativeNoSOA
		dnsOverview.SystemBypass = summary.DNS.SystemBypass
		if dnsEngine != nil {
			dnsOverview.Cached = dnsEngine.Status().Cached
		}
		dnsOverview.MaxEntries = dnsMaxEntries
		if dnsOverview.MaxEntries == 0 {
			dnsOverview.MaxEntries = 4096
		}
		dnsOverview.OtherQueries = summary.DNS.UpstreamQueries
		if summary.DNS.Queries > 0 {
			dnsOverview.HitRate = fmt.Sprintf("%.1f%%", summary.DNS.HitRate)
		} else {
			dnsOverview.HitRate = "0%"
		}
		dnsOverview.Latency = web.DNSLatency{
			OverallMs:  summary.DNS.Latency.OverallMs,
			FreshMs:    summary.DNS.Latency.FreshMs,
			StaleMs:    summary.DNS.Latency.StaleMs,
			UpstreamMs: summary.DNS.Latency.UpstreamMs,
			FailureMs:  summary.DNS.Latency.FailureMs,
		}
		upReqs := make(map[string]uint64, len(summary.DNS.Upstreams))
		for _, u := range summary.DNS.Upstreams {
			if u.Requests > 0 {
				upReqs[u.Name] = u.Requests
			}
		}
		dnsOverview.UpstreamRequests = upReqs
	}

	return web.OverviewData{
		Driver:       driver,
		CaptureState: s.captureState(captureCfg.Mode),
		Scope:        web.ScopeText(captureCfg.Scope, captureCfg.Mode, captureCfg.IPv4, captureCfg.IPv6),
		Generation:   generation,
		ActiveTCP:    len(activeSnap),
		MaxTCP:       maxTCP,
		TCPErrors: web.TCPErrors{
			LimitRejected: summary.TCP.Errors.LimitRejected,
			RoutingFailed: summary.TCP.Errors.RoutingFailed,
			PrepareFailed: summary.TCP.Errors.PrepareFailed,
			DialFailed:    summary.TCP.Errors.DialFailed,
			RelayFailed:   summary.TCP.Errors.RelayFailed,
		},
		Connected:   connected,
		ActiveConns: activeConns,
		UDPStats:    udp,
		DNSStats:    dnsOverview,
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

func (s *state) statsSnapshot() stats.Snapshot {
	s.mu.Lock()
	connected := make(map[string]uint64, len(s.connected))
	for k, v := range s.connected {
		connected[k] = v
	}
	tcpFailed := make(map[string]uint64, len(s.tcpOutboundFailed))
	for k, v := range s.tcpOutboundFailed {
		tcpFailed[k] = v
	}
	tcpRelayFailed := make(map[string]uint64, len(s.tcpOutboundRelayFailed))
	for k, v := range s.tcpOutboundRelayFailed {
		tcpRelayFailed[k] = v
	}
	dnsEngine := s.dns
	s.mu.Unlock()

	udp := s.udpStats()
	tcpErr := s.tcpStats()
	dnsDet := dnsEngine.DetailedStats()
	dnsUpstreams := make(map[string]stats.DNSUpstreamCounters, len(dnsDet.Upstreams))
	for name, u := range dnsDet.Upstreams {
		dnsUpstreams[name] = stats.DNSUpstreamCounters{
			Requests:       u.Requests,
			Failures:       u.Failures,
			LatencyCount:   u.LatencyCount,
			LatencyTotalNs: u.LatencyTotalNs,
		}
	}

	return stats.Snapshot{
		TCPConnected:           connected,
		TCPOutboundFailed:      tcpFailed,
		TCPOutboundRelayFailed: tcpRelayFailed,
		TCPIPv4:                s.tcpIPv4.Load(),
		TCPIPv6:                s.tcpIPv6.Load(),
		IPv6Attempts:           s.ipv6Attempts.Load(),
		IPv6Fallbacks:          s.ipv6Fallbacks.Load(),
		TCPErrors: stats.TCPErrors{
			LimitRejected: tcpErr.LimitRejected,
			RoutingFailed: tcpErr.RoutingFailed,
			PrepareFailed: tcpErr.PrepareFailed,
			DialFailed:    tcpErr.DialFailed,
			RelayFailed:   tcpErr.RelayFailed,
		},
		UDPOpened:                udp.Opened,
		UDPOutboundFailed:        udp.OpenedFailed,
		UDPOutboundSessionFailed: udp.SessionFailed,
		UDPIPv4:                  udp.IPv4Opened,
		UDPIPv6:                  udp.IPv6Opened,
		UDPDrops: stats.UDPDrops{
			InvalidInput: udp.Drops.InvalidInput,
			NoRoute:      udp.Drops.NoRoute,
			SessionLimit: udp.Drops.SessionLimit,
			QueueFull:    udp.Drops.QueueFull,
			Budget:       udp.Drops.Budget,
			SessionExit:  udp.Drops.SessionExit,
		},
		UDPFailures: stats.UDPFailures{
			Open:       udp.Failures.Open,
			ReplySetup: udp.Failures.ReplySetup,
			Send:       udp.Failures.Send,
			Receive:    udp.Failures.Receive,
			ReplyWrite: udp.Failures.ReplyWrite,
		},
		KernelDropped:  udp.KernelDropped,
		CaptureDropped: udp.CaptureDropped,
		DNSEnabled:     dnsDet.Enabled,
		DNS: stats.DNSCounters{
			Queries:              dnsDet.Queries,
			CacheHits:            dnsDet.CacheHits,
			StaleHits:            dnsDet.StaleHits,
			UncacheableQueries:   dnsDet.UncacheableQueries,
			UncacheableResponses: dnsDet.UncacheableResponses,
			NegativeNoSOA:        dnsDet.NegativeNoSOA,
			SystemBypass:         dnsDet.SystemBypass,
			Fallbacks:            dnsDet.Fallbacks,
			Failures:             dnsDet.Failures,
			FreshLatency:         stats.LatencyCounter{Count: dnsDet.FreshLatency.Count, TotalNs: dnsDet.FreshLatency.TotalNs},
			StaleLatency:         stats.LatencyCounter{Count: dnsDet.StaleLatency.Count, TotalNs: dnsDet.StaleLatency.TotalNs},
			UpstreamLatency:      stats.LatencyCounter{Count: dnsDet.UpstreamLatency.Count, TotalNs: dnsDet.UpstreamLatency.TotalNs},
			FailureLatency:       stats.LatencyCounter{Count: dnsDet.FailureLatency.Count, TotalNs: dnsDet.FailureLatency.TotalNs},
			Upstreams:            dnsUpstreams,
		},
	}
}

func (s *state) statsLiveContext() stats.LiveContext {
	s.mu.Lock()
	maxTCP := s.cfg.Network.MaxConnections
	maxUDP := s.cfg.Network.MaxUDPSessions
	outTypes := make(map[string]string, len(s.cfg.Outbounds))
	for name, ob := range s.cfg.Outbounds {
		outTypes[name] = ob.Type
	}
	dnsTypes := make(map[string]string, len(s.cfg.DNS.Upstreams))
	for name, up := range s.cfg.DNS.Upstreams {
		dnsTypes[name] = up.Type
	}
	s.mu.Unlock()

	udp := s.udpStats()
	return stats.LiveContext{
		MaxTCP:           maxTCP,
		MaxUDP:           maxUDP,
		PendingBytes:     udp.PendingBytes,
		PendingLimit:     udp.PendingLimit,
		OutboundTypes:    outTypes,
		DNSUpstreamTypes: dnsTypes,
	}
}

func (s *state) Stats(rangeKey string) (stats.Report, error) {
	now := time.Now()
	snap := s.statsSnapshot()
	live := s.statsLiveContext()
	if s.statsStore == nil {
		fallback := stats.NewStore(stats.Options{StartedAt: s.startedAt, RetentionDays: 1, PersistEnabled: false})
		return fallback.Query(stats.RangeSession, now, snap, live)
	}
	return s.statsStore.Query(rangeKey, now, snap, live)
}

func (s *state) autoStats(ctx context.Context) {
	if s.statsStore == nil {
		return
	}
	collectTicker := time.NewTicker(10 * time.Second)
	defer collectTicker.Stop()

	var syncTicker *time.Ticker
	var syncC <-chan time.Time
	resetSync := func() {
		if syncTicker != nil {
			syncTicker.Stop()
			syncTicker = nil
			syncC = nil
		}
		s.mu.Lock()
		persist := s.cfg.Stats.Persist
		s.mu.Unlock()
		if persist.IsEnabled() && persist.SyncInterval > 0 {
			syncTicker = time.NewTicker(persist.SyncInterval)
			syncC = syncTicker.C
		}
	}
	resetSync()
	defer func() {
		if syncTicker != nil {
			syncTicker.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.statsTimer:
			resetSync()
		case now := <-collectTicker.C:
			s.statsStore.Collect(now, s.statsSnapshot())
		case now := <-syncC:
			s.statsStore.Collect(now, s.statsSnapshot())
			if err := s.statsStore.Save(now); err != nil {
				logging.Warnf("stats persistence: save failed: %v", err)
			}
		}
	}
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
