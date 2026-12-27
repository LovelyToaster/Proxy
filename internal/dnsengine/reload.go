package dnsengine

import (
	"proxy.local/m0/internal/logging"
)

// Replace takes ownership of the prepared policies while keeping listeners and counters.
func (e *Engine) Replace(next *Engine) {
	next.stopPersist()

	// 先持有 persistMu 再进入 policyMu。旧代查询全部结束后才能关闭其上游。
	e.persistMu.Lock()
	if e.closed {
		e.persistMu.Unlock()
		next.prepared = true
		next.Close()
		return
	}
	// Compare immutable policies and cache keys outside the query write lock.
	sameConfig := samePolicyConfig(e.policySource, next.policySource)
	sameGeoSite := sameConfig && e.policySource.geoSiteID == next.policySource.geoSiteID
	if next.prepared && next.policySource != nil {
		if sameGeoSite {
			next.cachePrefix = e.cachePrefix
		} else {
			next.cachePrefix, _ = next.policySource.cachePrefixes()
		}
	}
	var keep map[cacheKey]struct{}
	if sameConfig && !sameGeoSite && e.cache.capacity() > 0 {
		keep = compatibleCacheKeys(e.cache.keys(), e.policySource, next.policySource)
	}
	e.stopPersistLocked()
	e.policyMu.Lock()
	oldGen := e.generation.Swap(nil)
	oldServers, oldBootstrap := e.upstreams, e.bootstrap
	var kept, removed int
	switch {
	case keep != nil:
		kept, removed = e.cache.retain(keep)
		next.cache = e.cache
	case next.cachePrefix != "" && next.cachePrefix == e.cachePrefix:
		next.cache = e.cache
	}
	e.cachePrefix = next.cachePrefix
	e.policySource = next.policySource
	e.resolver = next.resolver
	e.upstreams, e.bootstrap, e.rules, e.compiled, e.matchers, e.fallback, e.cache = next.upstreams, next.bootstrap, next.rules, next.compiled, next.matchers, next.fallback, next.cache
	e.cachePersist = next.cachePersist
	if e.fallbackMap != nil {
		e.fallbackMap.clear()
	}
	e.startPersistLocked()
	e.policyMu.Unlock()
	if keep != nil {
		logging.Infof("DNS cache after GeoSite update: kept=%d removed=%d", kept, removed)
	}
	// Only engines that served queries can still have callers using the old upstreams.
	if oldGen == nil {
		_ = closeUpstreams(oldServers, oldBootstrap)
	} else {
		e.retired.Go(func() { oldGen.live.Wait(); _ = closeUpstreams(oldServers, oldBootstrap) })
	}
	e.persistMu.Unlock()
}
