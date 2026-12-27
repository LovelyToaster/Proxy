package dnsengine

import (
	"errors"
	"fmt"
	"os"
	"time"

	"proxy.local/m0/internal/logging"
)

func (e *Engine) Flush() error {
	if e == nil {
		return errors.New("DNS is disabled")
	}
	e.persistMu.Lock()
	defer e.persistMu.Unlock()
	if e.closed {
		return errors.New("DNS is closed")
	}
	e.stopPersistLocked()
	defer e.startPersistLocked()
	e.policyMu.Lock()
	g := e.current()
	e.generation.Store(&queryGeneration{live: g.live})
	e.cache.clear()
	if e.fallbackMap != nil {
		e.fallbackMap.clear()
	}
	file := e.cachePersist.File
	e.policyMu.Unlock()
	if file != "" {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("DNS memory cache cleared, disk cache removal failed: %w", err)
		}
	}
	return nil
}

func (e *Engine) savePersist() {
	if e == nil {
		return
	}
	e.policyMu.RLock()
	persist := e.cachePersist
	prefix := e.cachePrefix
	c := e.cache
	e.policyMu.RUnlock()

	if !persist.IsEnabled() || persist.File == "" || c == nil || c.capacity() == 0 {
		return
	}
	snapshots := c.snapshot()
	for i := range snapshots {
		snapshots[i].Key.policy = prefix + snapshots[i].Key.policy
	}
	if err := saveToFile(persist.File, snapshots); err != nil {
		logging.Warnf("DNS cache persistence: save failed: %v", err)
	}
}

func (e *Engine) startPersistLocked() {
	if !e.cachePersist.IsEnabled() || e.cachePersist.File == "" || e.cachePersist.SyncInterval <= 0 || e.cache == nil || e.cache.capacity() == 0 {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	e.persistStop = stop
	e.persistDone = done
	go e.periodicSync(e.cachePersist.SyncInterval, stop, done)
}

func (e *Engine) stopPersist() {
	e.persistMu.Lock()
	defer e.persistMu.Unlock()
	e.stopPersistLocked()
}

func (e *Engine) stopPersistLocked() {
	if e.persistStop == nil {
		return
	}
	close(e.persistStop)
	<-e.persistDone
	e.persistStop = nil
	e.persistDone = nil
}

func (e *Engine) periodicSync(interval time.Duration, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			e.savePersist()
		}
	}
}
