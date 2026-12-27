package core

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"proxy.local/m0/internal/buildinfo"
	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/ipc"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
	"proxy.local/m0/internal/web"
)

var Version = buildinfo.Version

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
	return serveManaged(parent, path, directory, ready, apply, capture.StartResolved)
}

type startGuard func(config.Capture, string, *net.Resolver, ...map[string]config.Outbound) (*capture.Guard, error)

func serveManaged(parent context.Context, path, directory string, ready func(), apply func(bool) error, start startGuard) error {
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
	var listeners []capture.Listener
	var packets []*capture.PacketListener
	// 失败回滚和正常退出共用同一个关闭入口。闭包也涵盖稍后追加的 Guard 包监听。
	closeInputs := sync.OnceFunc(func() {
		closeListeners(listeners)
		closePackets(packets)
		if status != nil {
			status.Close()
		}
		control.Close()
	})
	defer closeInputs()
	listeners, err = openListeners(cfg)
	if err != nil {
		return err
	}
	packets, err = openPackets(cfg)
	if err != nil {
		return err
	}
	if err := parent.Err(); err != nil {
		return err
	}

	var webServer *web.Server
	if cfg.Web.Enabled && cfg.Web.Listen != "" {
		var err error
		webServer, err = web.New(cfg.Web.Listen, state, state.startedAt)
		if err != nil {
			return fmt.Errorf("web dashboard: %w", err)
		}
		logging.Infof("web dashboard listening on http://%s", webServer.Addr().String())
	}
	closeWeb := sync.OnceFunc(func() {
		if webServer != nil {
			webServer.Close()
		}
	})
	defer closeWeb()
	if err := capture.CheckDNSHijackPort(cfg.Capture); err != nil {
		return err
	}

	dnsServers, err := state.dns.Start()
	if err != nil {
		return err
	}
	defer dnsServers.Close()

	guard, err := start(cfg.Capture, directory, state.dns.Dialer(capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive)).Resolver, cfg.Outbounds)
	if err != nil {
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
	ipcWorkers.Go(func() { state.serveIPC(ctx, control, path, cancel, false, failure) })
	if status != nil {
		ipcWorkers.Go(func() { state.serveIPC(ctx, status, path, cancel, true, failure) })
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
	closeWeb()
	// Remove kernel capture before closing the listeners and draining streams.
	if guard != nil {
		err = errors.Join(err, guard.Close())
	}
	closeInputs()
	acceptors.Wait()
	drainConnections(&connections, closeSessions)
	ipcWorkers.Wait()
	<-geoDone
	<-statsDone
	if state.statsStore != nil {
		now := state.collectStats()
		if saveErr := state.statsStore.Save(now); saveErr != nil {
			logging.Warnf("stats persistence: save failed: %v", saveErr)
		}
	}
	state.updates.Lock()
	state.updates.Unlock()
	return err
}
