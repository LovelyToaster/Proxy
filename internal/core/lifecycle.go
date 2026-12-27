package core

import (
	"context"
	"sync"
	"time"
)

// 调用前必须已停止接收，保证不会再添加连接。
func drainConnections(connections *sync.WaitGroup, closeSessions context.CancelFunc) {
	drained := make(chan struct{})
	go func() { connections.Wait(); close(drained) }()
	select {
	case <-drained:
	case <-time.After(3 * time.Second):
		closeSessions()
		<-drained
	}
}
