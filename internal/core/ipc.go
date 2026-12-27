package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"proxy.local/m0/internal/ipc"
	"proxy.local/m0/internal/logging"
)

// Windows 管道和 Unix 套接字都可能返回未标记为 Temporary 的可恢复错误。
// 每次成功接收后重置退避。只读端故障不应使私有管理端和转发停止。
func acceptIPC(ctx context.Context, listener net.Listener, readOnly bool) (net.Conn, error) {
	const maxRetries = 10
	delay := 10 * time.Millisecond
	endpoint := "control"
	if readOnly {
		endpoint = "status"
	}
	for retries := 0; ctx.Err() == nil; retries++ {
		conn, err := listener.Accept()
		if err == nil {
			if retries > 0 {
				logging.Infof("IPC %s recovered after %d retries", endpoint, retries)
			}
			return conn, nil
		}
		if ctx.Err() != nil {
			break
		}
		if errors.Is(err, net.ErrClosed) || (!readOnly && retries >= maxRetries) {
			return nil, fmt.Errorf("IPC %s accept failed after %d retries: %w", endpoint, retries, err)
		}
		if retries == 0 || retries == maxRetries {
			logging.Warnf("IPC %s accept failed, retrying in %s: %v", endpoint, delay, err)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, time.Second)
	}
	return nil, ctx.Err()
}

func (s *state) serveIPC(ctx context.Context, listener net.Listener, path string, stop func(), readOnly bool, failure chan<- error) {
	reading := make(chan struct{}, 32)
	queries := make(chan struct{}, 16)
	updates := make(chan struct{}, 4)
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		conn, err := acceptIPC(ctx, listener, readOnly)
		if err != nil {
			if ctx.Err() == nil {
				logging.Errorf("%v", err)
				if !readOnly {
					// 先通知主循环取消上下文，再等待可能依赖取消的请求。
					select {
					case failure <- err:
					default:
					}
				}
			}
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
