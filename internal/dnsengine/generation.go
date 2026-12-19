package dnsengine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
	"proxy.local/m0/internal/config"
)

const maxRefresh = 16

type queryGeneration struct {
	live           *sync.WaitGroup // shared across flushes, retired on upstream replacement
	miss, fallback singleflight.Group
}

type refreshKey struct {
	generation *queryGeneration
	key        cacheKey
}

func (e *Engine) current() *queryGeneration {
	// Replace may retire a newly published generation between a failed CAS and a load.
	for {
		if g := e.generation.Load(); g != nil {
			return g
		}
		g := &queryGeneration{live: new(sync.WaitGroup)}
		if e.generation.CompareAndSwap(nil, g) {
			return g
		}
	}
}

func (e *Engine) putCurrent(g *queryGeneration, key cacheKey, response *dns.Msg) {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	if e.current() == g {
		e.recordPutReject(e.cache.put(key, response, time.Now()))
	}
}

func samePolicyConfig(old, next *infrastructure) bool {
	if old == nil || next == nil {
		return false
	}
	oldConfig, nextConfig := old.cfg, next.cfg
	oldConfig.GeoSiteFile, nextConfig.GeoSiteFile = "", ""
	if !reflect.DeepEqual(&oldConfig, &nextConfig) {
		return false
	}
	for _, up := range next.cfg.Upstreams {
		if up.Outbound != "" && old.outbounds[up.Outbound] != next.outbounds[up.Outbound] {
			return false
		}
	}
	return true
}

func (r *infrastructure) cachePrefixes() (current, legacy string) {
	cfg := r.cfg
	if r.geoSiteID == "" && cfg.GeoSiteFile != "" {
		legacy = policyPrefix(cfg, r.outbounds, "")
	}
	cfg.GeoSiteFile = ""
	return policyPrefix(cfg, r.outbounds, r.geoSiteID), legacy
}

// Compare DNS paths using the same dependency hosts as the runtime resolver.
// This is called only when the rest of the DNS configuration is equal.
func compatibleCacheKeys(keys []cacheKey, old, next *infrastructure) map[cacheKey]struct{} {
	upstreams := make(map[string]bool)
	var sameUpstream func(string) bool
	sameUpstream = func(name string) bool {
		if same, checked := upstreams[name]; checked {
			return same
		}
		item, exists := old.cfg.Upstreams[name]
		upstreams[name] = false
		if !exists {
			return false
		}
		for _, host := range old.upstreamHosts(item) {
			if needsDNS(host) {
				policy := old.policy(host)
				if policy != next.policy(host) || !sameUpstream(policy) {
					return false
				}
			}
		}
		upstreams[name] = true
		return true
	}

	stableDomains := make(map[string]string)
	keep := make(map[cacheKey]struct{}, len(keys))
	for _, key := range keys {
		name := key.question.Name
		policy, checked := stableDomains[name]
		if !checked {
			policy = old.policy(name)
			if policy != next.policy(name) || !sameUpstream(policy) {
				policy = ""
			}
			stableDomains[name] = policy
		}
		if policy == "" {
			continue
		}
		if key.policy == policy || old.cfg.Upstreams[policy].Type == "system" && hasSystemCacheSignature(key.policy, policy) {
			keep[key] = struct{}{}
		}
	}
	return keep
}

func hasSystemCacheSignature(key, policy string) bool {
	suffix, ok := strings.CutPrefix(key, policy)
	if !ok || len(suffix) != 17 || suffix[0] != '#' {
		return false
	}
	var signature [8]byte
	_, err := hex.Decode(signature[:], []byte(suffix[1:]))
	return err == nil
}

// Scope disk entries to the resolving policy. Never persist outbound credentials.
func policyPrefix(cfg config.DNS, outbounds map[string]config.Outbound, geoSiteID string) string {
	used := map[string]config.Outbound{}
	for _, up := range cfg.Upstreams {
		if up.Outbound != "" {
			used[up.Outbound] = outbounds[up.Outbound]
		}
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	if enc.Encode(cfg) != nil || enc.Encode(used) != nil {
		return ""
	}
	if geoSiteID != "" {
		_, _ = h.Write([]byte(geoSiteID))
	}
	return hex.EncodeToString(h.Sum(nil)[:16]) + "/"
}

func compatibleEntries(items []cacheSnapshot, prefix, legacy string) []cacheSnapshot {
	if prefix == "" {
		return nil
	}
	out := items[:0]
	for _, entry := range items {
		name, ok := strings.CutPrefix(entry.Key.policy, prefix)
		if !ok && legacy != "" {
			name, ok = strings.CutPrefix(entry.Key.policy, legacy)
		}
		if ok {
			entry.Key.policy = name
			out = append(out, entry)
		}
	}
	return out
}
