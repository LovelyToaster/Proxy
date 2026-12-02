package capture

import (
	"sync/atomic"
	"testing"
	"time"

	"proxy.local/m0/internal/windivert"
)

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

func (b *testWindowsBackend) Done() <-chan struct{} { return b.done }

func TestWindowsGuardWaitsAndRecovers(t *testing.T) {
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
}
