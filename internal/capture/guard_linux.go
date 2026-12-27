package capture

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/outbound"
)

type Guard struct {
	input  io.WriteCloser
	done   chan struct{}
	stop   chan struct{}
	err    error
	active atomic.Bool
}

func Start(c config.Capture, directory string, upstreams ...map[string]config.Outbound) (*Guard, error) {
	return startLinux(c, directory, nil, upstreams...)
}

func startLinux(c config.Capture, directory string, resolver *net.Resolver, upstreams ...map[string]config.Outbound) (*Guard, error) {
	if c.Mode == "off" {
		return nil, nil
	}
	var endpoints []outbound.LocalUpstream
	if len(upstreams) > 0 {
		var err error
		endpoints, err = localUpstreamEndpoints(c, resolver, upstreams[0])
		if err != nil {
			return nil, err
		}
	}
	if err := checkNamespace(c.Namespace, isHostScope(c)); err != nil {
		return nil, err
	}
	// Persist the exact namespace even when global configuration omits it.
	if c.Namespace == "" {
		var err error
		c.Namespace, err = os.Readlink("/proc/self/ns/net")
		if err != nil {
			return nil, err
		}
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	command := exec.Command(executable, "--capture-guard", directory)
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	command.Stderr = logging.Default.StdBridgeWriter(slog.LevelInfo)
	in, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := command.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	if err := command.Start(); err != nil {
		in.Close()
		out.Close()
		return nil, err
	}

	g := &Guard{input: in, done: make(chan struct{}), stop: make(chan struct{})}
	ready := make(chan error, 1)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		reader := bufio.NewScanner(out)
		first := true
		for reader.Scan() {
			switch reader.Text() {
			case StateActive, StateWaitingUpstream:
				g.active.Store(reader.Text() == StateActive)
				if first {
					ready <- nil
					first = false
				}
			default:
				if first {
					ready <- errors.New("invalid capture guard response")
					first = false
				}
			}
		}
		g.active.Store(false)
		if first {
			ready <- errors.Join(io.EOF, reader.Err())
		}
	}()
	if err := json.NewEncoder(in).Encode(linuxGuardInput{c, endpoints}); err != nil {
		in.Close()
		command.Wait()
		return nil, err
	}
	select {
	case err = <-ready:
	case <-time.After(30 * time.Second):
		err = errors.New("capture guard startup timed out")
	}
	if err != nil {
		in.Close()
		command.Wait()
		return nil, fmt.Errorf("capture guard: %w", err)
	}
	go func() {
		<-readDone
		g.err = command.Wait()
		close(g.done)
	}()
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-g.done:
				return
			case <-g.stop:
				return
			case <-ticker.C:
				if _, err := in.Write([]byte{1}); err != nil {
					return
				}
			}
		}
	}()
	return g, nil
}

func (g *Guard) Done() <-chan struct{} { return g.done }

func (g *Guard) State() string {
	if g == nil {
		return StateOff
	}
	if g.active.Load() {
		return StateActive
	}
	return StateWaitingUpstream
}
func (g *Guard) Close() error {
	close(g.stop)
	g.input.Close()
	<-g.done
	return g.err
}

func RunGuard(directory string) (result error) {
	decoder := json.NewDecoder(os.Stdin)
	var input linuxGuardInput
	if err := decoder.Decode(&input); err != nil {
		return err
	}
	cfg := input.Capture
	if err := checkNamespace(cfg.Namespace, isHostScope(cfg)); err != nil {
		return err
	}
	if err := config.ValidateCapture(cfg); err != nil {
		return err
	}
	tools, err := ownedTools()
	if err != nil {
		return err
	}
	lock, err := captureLock(cfg.Namespace)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := os.Lstat(filepath.Join(directory, journalName)); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			err = errors.New("stale capture journal; run capture-cleanup before starting")
		}
		return err
	}

	var state *journal
	var groups []upstreamGroup
	withdraw := func() error {
		if state == nil {
			return nil
		}
		if err := tools.cleanup(*state, directory); err != nil {
			return err
		}
		state, groups = nil, nil
		return nil
	}
	defer func() { result = errors.Join(result, withdraw()) }()
	waiting := false
	var waitingSince time.Time
	refreshUpstreams := func() error {
		next, err := discoverUpstreamGroups(input.Upstreams)
		if errors.Is(err, errUpstreamUnavailable) {
			if err := withdraw(); err != nil {
				return err
			}
			if !waiting {
				waiting = true
				waitingSince = time.Now()
				logging.Debugf("Linux 接管等待恢复 reason=upstream_unavailable")
				logging.Infof("等待本机上游，透明接管已暂停：%v", err)
				fmt.Println(StateWaitingUpstream)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if state == nil {
			prepared, err := tools.prepare(cfg, directory, next)
			if err != nil {
				return err
			}
			state = &prepared
			if err := tools.activate(prepared, cfg, next); err != nil {
				return err
			}
			if prepared.priority() != rulePriority {
				logging.Infof("capture policy rule priority: %s", prepared.priority())
			}
			for _, group := range next {
				logging.Infof("local upstream bypass: %s", group.Path)
			}
			if waiting {
				logging.Debugf("Linux 接管恢复完成 duration=%s", time.Since(waitingSince).Round(time.Millisecond))
				logging.Infof("本机上游已就绪，透明接管已启用")
				waiting = false
			}
			fmt.Println(StateActive)
		} else if !slices.Equal(groups, next) {
			if err := tools.updateUpstreamGroups(state.Table, next); err != nil {
				return err
			}
			for _, group := range next {
				logging.Infof("local upstream bypass refreshed: %s", group.Path)
			}
		}
		groups = next
		return nil
	}
	if err := refreshUpstreams(); err != nil {
		return err
	}
	heartbeats := make(chan struct{}, 1)
	go func() {
		defer close(heartbeats)
		input := io.MultiReader(decoder.Buffered(), os.Stdin)
		var b [64]byte
		for {
			if _, err := input.Read(b[:]); err != nil {
				return
			}
			select {
			case heartbeats <- struct{}{}:
			default:
			}
		}
	}()
	lease := time.NewTimer(3 * time.Second)
	defer lease.Stop()
	refresh := time.NewTicker(500 * time.Millisecond)
	defer refresh.Stop()
	for {
		select {
		case _, open := <-heartbeats:
			if !open {
				return nil
			}
			if !lease.Stop() {
				select {
				case <-lease.C:
				default:
				}
			}
			lease.Reset(3 * time.Second)
		case <-lease.C:
			return errors.New("capture lease expired")
		case <-refresh.C:
			if len(input.Upstreams) == 0 {
				continue
			}
			if err := refreshUpstreams(); err != nil {
				return err
			}
		}
	}
}
