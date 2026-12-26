package capture

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"proxy.local/m0/internal/logbuffer"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/packetbuf"
	"proxy.local/m0/internal/windivert"
)

type testUDPTokenBackend struct {
	windowsBackend
	ctx      context.Context
	sent     int
	released int
}

func (b *testUDPTokenBackend) AcquireUDP(netip.AddrPort) (context.Context, func(), error) {
	return b.ctx, func() { b.released++ }, nil
}

func (b *testUDPTokenBackend) ReplyPacketFrom(netip.AddrPort, netip.AddrPort, []byte) error {
	if b.ctx.Err() != nil {
		return net.ErrClosed
	}
	b.sent++
	return nil
}

func TestUDPTokenBackendSwap(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first, next := &testUDPTokenBackend{ctx: ctx}, &testUDPTokenBackend{ctx: t.Context()}
	g := Guard{backend: first, changed: make(chan struct{})}
	listener := PacketListener{AcquireUDP: g.acquireUDP}
	peer, target := netip.MustParseAddrPort("[fd00::1]:1"), netip.MustParseAddrPort("192.0.2.1:53")
	flow, err := listener.BindUDP(peer)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := listener.UDPReply(flow, peer, target)
	if err != nil {
		t.Fatal(err)
	}
	g.publish(next)
	cancel()
	if err := reply.Write([]byte("old")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("old reply after backend replacement: %v", err)
	}
	flow.Release()
	flow, err = listener.BindUDP(peer)
	if err != nil {
		t.Fatal(err)
	}
	reply, err = listener.UDPReply(flow, peer, target)
	if err != nil {
		t.Fatal(err)
	}
	if err := reply.Write([]byte("new")); err != nil {
		t.Fatal(err)
	}
	flow.Release()
	if first.sent != 0 || first.released != 1 || next.sent != 1 || next.released != 1 {
		t.Fatalf("reply or release used the wrong backend: old=%+v, new=%+v", first, next)
	}
}

type testWindowsBackend struct {
	windowsBackend
	ready *atomic.Bool
	done  chan struct{}
}

func (b *testWindowsBackend) CheckUpstreams() error {
	if !b.ready.Load() {
		return windivert.ErrUpstreamUnavailable
	}
	return nil
}

func (b *testWindowsBackend) Close() error {
	close(b.done)
	return nil
}

func (b *testWindowsBackend) Done() <-chan struct{}     { return b.done }
func (b *testWindowsBackend) UDPDrops() (uint64, error) { return 0, nil }

func TestRecoveryDiagnosticsWindowsGuardWaitsAndRecovers(t *testing.T) {
	previous := logging.Status().Current
	_, _ = logging.SetTemporaryLevel("debug")
	defer func() { _, _ = logging.SetTemporaryLevel(previous) }()
	logStart := logbuffer.Default.Read(0).Next
	var ready atomic.Bool
	started := make(chan *testWindowsBackend, 2)
	start := func() (windowsBackend, error) {
		if !ready.Load() {
			return nil, windivert.ErrUpstreamUnavailable
		}
		backend := &testWindowsBackend{ready: &ready, done: make(chan struct{})}
		started <- backend
		return backend, nil
	}
	g := &Guard{changed: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	go g.run(start, nil)
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	assertState := func(want string) {
		t.Helper()
		timeout := time.After(4 * time.Second)
		for {
			_, changed := g.snapshot()
			if g.State() == want {
				return
			}
			select {
			case <-changed:
			case <-g.Done():
				t.Fatal("guard exited during recovery")
			case <-timeout:
				t.Fatalf("capture state = %s, want %s", g.State(), want)
			}
		}
	}
	assertState(StateWaitingUpstream)
	ready.Store(true)
	assertState(StateActive)
	first := <-started
	ready.Store(false)
	assertState(StateWaitingUpstream)
	select {
	case <-first.Done():
	default:
		t.Fatal("capture still open while waiting for the upstream")
	}
	ready.Store(true)
	assertState(StateActive)
	second := <-started
	if second == first {
		t.Fatal("recovery reused the closed capture")
	}
	var waiting, recovered bool
	for _, event := range logbuffer.Default.Read(logStart).Entries {
		if event.Level == "debug" {
			waiting = waiting || strings.Contains(event.Text, "等待恢复 reason=upstream_unavailable")
			recovered = recovered || strings.Contains(event.Text, "恢复完成 duration=")
		}
	}
	if !waiting || !recovered {
		t.Fatal("missing wait reason or recovery duration in debug logs")
	}
}

type testOwnedPacket struct {
	buf    packetbuf.Buffer
	peer   netip.AddrPort
	target netip.AddrPort
	err    error
}

type testOwnedWindowsBackend struct {
	windowsBackend
	ready   *atomic.Bool
	done    chan struct{}
	packets chan testOwnedPacket
	once    sync.Once
}

func (b *testOwnedWindowsBackend) CheckUpstreams() error {
	if !b.ready.Load() {
		return windivert.ErrUpstreamUnavailable
	}
	return nil
}

func (b *testOwnedWindowsBackend) Close() error {
	b.once.Do(func() {
		close(b.done)
		close(b.packets)
		for rem := range b.packets {
			rem.buf.Release()
		}
	})
	return nil
}

func (b *testOwnedWindowsBackend) Done() <-chan struct{}     { return b.done }
func (b *testOwnedWindowsBackend) UDPDrops() (uint64, error) { return 0, nil }

func (b *testOwnedWindowsBackend) ReadOwnedPacket() (packetbuf.Buffer, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-b.packets
	if !ok {
		return packetbuf.Buffer{}, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	return p.buf, p.peer, p.target, p.err
}

func (b *testOwnedWindowsBackend) ReadPacket(dst []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-b.packets
	if !ok {
		return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	defer p.buf.Release()
	if p.err != nil {
		return 0, p.peer, p.target, p.err
	}
	return copy(dst, p.buf.Bytes()), p.peer, p.target, nil
}

type testLegacyReadOnlyBackend struct {
	windowsBackend
	done    chan struct{}
	packets chan []byte
	once    sync.Once
}

func (b *testLegacyReadOnlyBackend) CheckUpstreams() error     { return nil }
func (b *testLegacyReadOnlyBackend) UDPDrops() (uint64, error) { return 0, nil }
func (b *testLegacyReadOnlyBackend) Done() <-chan struct{}     { return b.done }
func (b *testLegacyReadOnlyBackend) Close() error {
	b.once.Do(func() { close(b.done); close(b.packets) })
	return nil
}
func (b *testLegacyReadOnlyBackend) ReadPacket(dst []byte) (int, netip.AddrPort, netip.AddrPort, error) {
	p, ok := <-b.packets
	if !ok {
		return 0, netip.AddrPort{}, netip.AddrPort{}, net.ErrClosed
	}
	return copy(dst, p), netip.MustParseAddrPort("127.0.0.1:40000"), netip.MustParseAddrPort("198.51.100.1:443"), nil
}

type testGuardDropBackend struct {
	windowsBackend
	drops       atomic.Uint64
	final       uint64
	readErr     error
	closing     chan struct{}
	finishClose chan struct{}
	closed      atomic.Int32
	done        chan struct{}
}

func (b *testGuardDropBackend) CheckUpstreams() error { return nil }
func (b *testGuardDropBackend) Done() <-chan struct{} { return b.done }

func (b *testGuardDropBackend) UDPDrops() (uint64, error) { return b.drops.Load(), b.readErr }

func (b *testGuardDropBackend) Close() error {
	if b.closed.Add(1) == 1 {
		if b.closing != nil {
			close(b.closing)
			<-b.finishClose
		}
		b.drops.Store(b.final)
		close(b.done)
	}
	return nil
}

func TestGuardCumulativeDrops(t *testing.T) {
	first := &testGuardDropBackend{final: 7, closing: make(chan struct{}), finishClose: make(chan struct{}), done: make(chan struct{})}
	first.drops.Store(6)
	guard := &Guard{backend: first, changed: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	check := func(want uint64) {
		t.Helper()
		if got, err := guard.udpDrops(); err != nil || got != want {
			t.Fatalf("capture drops = %d, %v, want %d", got, err, want)
		}
	}
	retired := make(chan error, 1)
	go func() { retired <- guard.retire(first) }()
	<-first.closing
	check(6)
	results := make(chan error, 1)
	queryDone := make(chan struct{})
	go func() {
		var last uint64
		for {
			select {
			case <-queryDone:
				results <- nil
				return
			default:
				got, err := guard.udpDrops()
				if err != nil || got < last {
					results <- errors.New("capture drops decreased during backend change")
					return
				}
				last = got
			}
		}
	}()
	defer func() {
		close(queryDone)
		if err := <-results; err != nil {
			t.Error(err)
		}
	}()
	close(first.finishClose)
	if err := <-retired; err != nil {
		t.Fatal(err)
	}
	check(7)
	if guard.State() != StateWaitingUpstream {
		t.Fatal("retired backend was still published")
	}
	next := &testGuardDropBackend{final: 2, done: make(chan struct{})}
	next.drops.Store(2)
	guard.publish(next)
	check(9)
	go guard.run(nil, next)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil || next.closed.Load() != 1 {
		t.Fatalf("repeated close = %v, backend closed %d times", err, next.closed.Load())
	}
	check(9)
	fresh := &Guard{}
	if got, err := fresh.udpDrops(); got != 0 || err != nil {
		t.Fatalf("new guard inherited drops: %d, %v", got, err)
	}
}

func TestGuardCumulativeReadFailure(t *testing.T) {
	badRead := errors.New("capture counter read failed")
	backend := &testGuardDropBackend{readErr: badRead, done: make(chan struct{})}
	g := Guard{backend: backend, completedDrops: 7, changed: make(chan struct{})}
	if got, err := g.udpDrops(); got != 7 || !errors.Is(err, badRead) {
		t.Fatalf("active fault = %d, %v", got, err)
	}
	_ = g.retire(backend)
	g.publish(&testGuardDropBackend{done: make(chan struct{})})
	if got, err := g.udpDrops(); got != 7 || !errors.Is(err, badRead) {
		t.Fatalf("retired fault = %d, %v", got, err)
	}
}

func TestWindowsGuardOwnedHandoffSwapAndClose(t *testing.T) {
	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func(raw []byte) {
			puts.Add(1)
			for i := range raw {
				raw[i] = 0xDD
			}
		},
	)
	defer restore()

	var ready atomic.Bool
	ready.Store(true)
	started := make(chan *testOwnedWindowsBackend, 4)
	start := func() (windowsBackend, error) {
		if !ready.Load() {
			return nil, windivert.ErrUpstreamUnavailable
		}
		b := &testOwnedWindowsBackend{
			ready:   &ready,
			done:    make(chan struct{}),
			packets: make(chan testOwnedPacket, 8),
		}
		started <- b
		return b, nil
	}

	first, err := start()
	if err != nil {
		t.Fatal(err)
	}
	firstBackend := <-started
	g := &Guard{backend: first, changed: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	go g.run(start, first)

	peer := netip.MustParseAddrPort("[fd00::1]:1")
	target := netip.MustParseAddrPort("198.51.100.10:443")

	// Queue two packets on backend #1: consume #1 and hold it across backend swap,
	// leave #2 unconsumed so backend #1 Close must drain and release it.
	firstBackend.packets <- testOwnedPacket{buf: packetbuf.Copy([]byte("from-gen-1")), peer: peer, target: target}
	firstBackend.packets <- testOwnedPacket{buf: packetbuf.Copy([]byte("unconsumed-gen-1")), peer: peer, target: target}

	held, gotPeer, gotTarget, err := g.readOwnedPacket()
	if err != nil || gotPeer != peer || gotTarget != target || !bytes.Equal(held.Bytes(), []byte("from-gen-1")) {
		t.Fatalf("read gen1: err=%v bytes=%q", err, held.Bytes())
	}

	// Trigger upstream pause (closes firstBackend and drains unconsumed-gen-1).
	ready.Store(false)
	deadline := time.After(4 * time.Second)
	for g.State() != StateWaitingUpstream {
		_, ch := g.snapshot()
		select {
		case <-ch:
		case <-deadline:
			t.Fatal("timed out waiting for pause")
		}
	}

	// Start a blocked reader while waiting for upstream recovery.
	readDone := make(chan struct {
		buf packetbuf.Buffer
		err error
	}, 1)
	go func() {
		buf, _, _, err := g.readOwnedPacket()
		readDone <- struct {
			buf packetbuf.Buffer
			err error
		}{buf: buf, err: err}
	}()

	ready.Store(true)
	var secondBackend *testOwnedWindowsBackend
	select {
	case secondBackend = <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("timed out waiting for recovery backend")
	}

	// Release packet from old backend AFTER backend swapped: must work cleanly with no cross-gen issue.
	held.Release()
	held.Release() // double release safe

	// Now push a packet on backend #2; the blocked reader must receive it.
	secondBackend.packets <- testOwnedPacket{buf: packetbuf.Copy([]byte("from-gen-2")), peer: peer, target: target}
	select {
	case res := <-readDone:
		if res.err != nil || !bytes.Equal(res.buf.Bytes(), []byte("from-gen-2")) {
			t.Fatalf("read gen2: err=%v bytes=%q", res.err, res.buf.Bytes())
		}
		res.buf.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("blocked readOwnedPacket did not receive gen2 packet")
	}

	// Verify blocked readOwnedPacket unblocks cleanly with net.ErrClosed on Guard.Close().
	closeRead := make(chan error, 1)
	go func() {
		buf, _, _, err := g.readOwnedPacket()
		buf.Release()
		closeRead <- err
	}()
	if err := g.Close(); err != nil {
		t.Fatalf("Guard.Close: %v", err)
	}
	select {
	case err := <-closeRead:
		if err != net.ErrClosed {
			t.Fatalf("expected net.ErrClosed on close, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked readOwnedPacket did not exit on Close")
	}

	if gets.Load() != puts.Load() {
		t.Fatalf("buffer leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}

func TestWindowsGuardOwnedFallbackForLegacyBackend(t *testing.T) {
	var gets, puts atomic.Int64
	restore := packetbuf.SetTestHooks(
		func(int) { gets.Add(1) },
		func([]byte) { puts.Add(1) },
	)
	defer restore()

	backend := &testLegacyReadOnlyBackend{
		done:    make(chan struct{}),
		packets: make(chan []byte, 2),
	}
	g := &Guard{backend: backend, changed: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	go g.run(func() (windowsBackend, error) { return backend, nil }, backend)
	defer g.Close()

	backend.packets <- []byte("legacy-payload")
	buf, _, _, err := g.readOwnedPacket()
	if err != nil || string(buf.Bytes()) != "legacy-payload" {
		t.Fatalf("legacy fallback: err=%v bytes=%q", err, buf.Bytes())
	}
	buf.Release()
	if gets.Load() != puts.Load() {
		t.Fatalf("legacy fallback leak: gets=%d puts=%d", gets.Load(), puts.Load())
	}
}
