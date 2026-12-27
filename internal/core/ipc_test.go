package core

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"proxy.local/m0/internal/ipc"
	"proxy.local/m0/internal/session"
)

type failingIPCListener struct {
	net.Listener
	failures int
	calls    int
	err      error
}

func (l *failingIPCListener) Accept() (net.Conn, error) {
	l.calls++
	if l.failures > 0 {
		l.failures--
		return nil, l.err
	}
	return l.Listener.Accept()
}

func TestIPCAcceptRecovery(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		name := "control"
		if readOnly {
			name = "status"
		}
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "run")
			listener, err := ipc.Listen(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			// 服务停止时客户端仍需读完响应，不能共用服务端的取消信号。
			clientCtx, finish := context.WithTimeout(t.Context(), 5*time.Second)
			defer finish()
			ctx, cancel := context.WithCancel(clientCtx)
			service := &state{udp: session.NewUDP(nil)}
			defer service.udp.Close()
			flaky := &failingIPCListener{Listener: listener, failures: 2, err: errors.New("transient")}
			failure := make(chan error, 1)
			done := make(chan struct{})
			go func() { defer close(done); service.serveIPC(ctx, flaky, "", cancel, readOnly, failure) }()
			defer func() {
				cancel()
				listener.Close()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("IPC did not stop")
				}
				select {
				case err := <-failure:
					t.Errorf("unexpected failure: %v", err)
				default:
				}
			}()
			if _, err := ipc.Call(clientCtx, dir, "status"); err != nil {
				t.Fatal(err)
			}
			_, err = ipc.Call(clientCtx, dir, "stop")
			if readOnly {
				if err == nil || !strings.Contains(err.Error(), "private management endpoint") || ctx.Err() != nil {
					t.Fatalf("read-only stop: %v, %v", err, ctx.Err())
				}
				if _, err := ipc.Call(clientCtx, dir, "status"); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				if !errors.Is(ctx.Err(), context.Canceled) {
					t.Fatal(ctx.Err())
				}
			case <-time.After(time.Second):
				t.Fatal("stop did not cancel")
			}
		})
	}
}

func TestIPCAcceptPersistentFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		injected := errors.New("persistent")
		l := &failingIPCListener{failures: 100, err: injected}
		failure := make(chan error, 1)
		start := time.Now()
		(&state{}).serveIPC(t.Context(), l, "", func() {}, false, failure)
		select {
		case err := <-failure:
			if !errors.Is(err, injected) {
				t.Fatal(err)
			}
		default:
			t.Fatal("missing failure notification")
		}
		if l.calls != 11 || time.Since(start) != 4270*time.Millisecond {
			t.Fatalf("calls=%d delay=%s", l.calls, time.Since(start))
		}
	})
}

func TestIPCAcceptCancelBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		l := &failingIPCListener{failures: 100, err: errors.New("unavailable")}
		failure := make(chan error, 1)
		done := make(chan struct{})
		go func() { defer close(done); (&state{}).serveIPC(ctx, l, "", cancel, true, failure) }()
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if l.calls != 11 {
			t.Fatalf("status calls=%d", l.calls)
		}
		start := time.Now()
		cancel()
		<-done
		if time.Since(start) != 0 || len(failure) != 0 {
			t.Fatal("cancel failed to interrupt status retry")
		}
	})
}

func TestIPCUnexpectedClose(t *testing.T) {
	for _, readOnly := range []bool{true, false} {
		l := &failingIPCListener{failures: 1, err: net.ErrClosed}
		failure := make(chan error, 1)
		(&state{}).serveIPC(t.Context(), l, "", func() {}, readOnly, failure)
		if l.calls != 1 || (len(failure) == 0) != readOnly {
			t.Fatalf("readOnly=%t calls=%d failures=%d", readOnly, l.calls, len(failure))
		}
	}
}
