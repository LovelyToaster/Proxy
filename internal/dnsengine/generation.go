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

func samePolicy(old, next *infrastructure) bool {
	if old == nil || next == nil || !reflect.DeepEqual(&old.cfg, &next.cfg) {
		return false
	}
	for _, up := range next.cfg.Upstreams {
		if up.Outbound != "" && old.outbounds[up.Outbound] != next.outbounds[up.Outbound] {
			return false
		}
	}
	return true
}

// Scope disk entries to the resolving policy. Never persist outbound credentials.
func policyPrefix(cfg config.DNS, outbounds map[string]config.Outbound) string {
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
	return hex.EncodeToString(h.Sum(nil)[:16]) + "/"
}

func compatibleEntries(items []cacheSnapshot, prefix string) []cacheSnapshot {
	if prefix == "" {
		return nil
	}
	out := items[:0]
	for _, entry := range items {
		if name, ok := strings.CutPrefix(entry.Key.policy, prefix); ok {
			entry.Key.policy = name
			out = append(out, entry)
		}
	}
	return out
}
