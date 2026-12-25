package stream

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type Conn interface {
	net.Conn
	CloseWrite() error
}

const (
	idleCopyBufSize  = 4 << 10
	burstCopyBufSize = 128 << 10
)

var (
	idleBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, idleCopyBufSize)
			return &b
		},
	}
	burstBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, burstCopyBufSize)
			return &b
		},
	}
)

func Relay(client, server Conn, idle time.Duration) error {
	var touch func()
	if idle > 0 {
		throttle := min(time.Second, idle/4)
		var lastTouch atomic.Int64
		touch = func() {
			now := time.Now()
			nowNano := now.UnixNano()
			prev := lastTouch.Load()
			if prev != 0 && nowNano-prev < int64(throttle) {
				return
			}
			if lastTouch.CompareAndSwap(prev, nowNano) {
				deadline := now.Add(idle)
				_ = client.SetDeadline(deadline)
				_ = server.SetDeadline(deadline)
			}
		}
		touch()
	}
	copyHalf := func(dst, src Conn) error {
		handled, err := trySplice(dst, src, touch)
		if !handled {
			err = copyAdaptive(dst, src, touch)
		}
		if err != nil {
			dst.Close()
			src.Close()
			return err
		}
		return dst.CloseWrite()
	}
	done := make(chan error, 1)
	go func() { done <- copyHalf(server, client) }()
	err := copyHalf(client, server)
	return errors.Join(err, <-done)
}

// copyAdaptive copies from src to dst using a small pooled buffer while idle or transferring
// small messages, promoting on demand to a larger pooled burst buffer when reads fill the
// small buffer, and demoting back when reads fall below the idle buffer size.
func copyAdaptive(dst io.Writer, src io.Reader, touch func()) error {
	bufPtr := idleBufPool.Get().(*[]byte)
	burst := false
	defer func() {
		if burst {
			burstBufPool.Put(bufPtr)
		} else {
			idleBufPool.Put(bufPtr)
		}
	}()

	for {
		buf := *bufPtr
		nr, er := src.Read(buf)
		if nr > 0 {
			if touch != nil {
				touch()
			}
			nw, ew := dst.Write(buf[:nr])
			if ew != nil {
				return ew
			}
			if nw != nr {
				return io.ErrShortWrite
			}
		}
		if er != nil {
			if er == io.EOF {
				return nil
			}
			return er
		}
		if !burst && nr == len(buf) {
			idleBufPool.Put(bufPtr)
			bufPtr = burstBufPool.Get().(*[]byte)
			burst = true
		} else if burst && nr < idleCopyBufSize {
			burstBufPool.Put(bufPtr)
			bufPtr = idleBufPool.Get().(*[]byte)
			burst = false
		}
	}
}
