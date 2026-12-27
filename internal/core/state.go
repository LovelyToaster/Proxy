package core

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/routing"
	"proxy.local/m0/internal/session"
	"proxy.local/m0/internal/stats"
)

type connection struct {
	ID          uint64         `json:"id"`
	Source      string         `json:"source"`
	Destination netip.AddrPort `json:"destination"`
	Outbound    string         `json:"outbound"`
	Generation  uint64         `json:"generation"`
	Started     time.Time      `json:"started"`
}

type routeSnapshot struct {
	cfg        config.Config
	routes     *routing.Table
	generation uint64
	dialer     net.Dialer
	udpPlans   map[string]*session.Route
	udpKeyMode routing.UDPKeyMode
	udpFixed   *session.Route
	useUDPL2   bool
}

type state struct {
	configPath        string
	lifecycle         context.Context
	startedAt         time.Time
	tcpRejected       atomic.Uint64
	tcpRoutingFailed  atomic.Uint64
	tcpPrepareFailed  atomic.Uint64
	tcpDialFailed     atomic.Uint64
	tcpRelayFailed    atomic.Uint64
	tcpIPv4           atomic.Uint64
	tcpIPv6           atomic.Uint64
	ipv6Attempts      atomic.Uint64
	ipv6Fallbacks     atomic.Uint64
	lastRejectWarning time.Time
	configSnapshot    *config.Snapshot // guarded by updates
	applyAutostart    func(bool) error
	runtimeDirectory  string
	mu                sync.Mutex
	// updates 串行化重载与 Geo 更新。mu 仅保护运行元数据和连接表。
	updates sync.Mutex
	// sampling 按取样顺序提交累计计数。不得在持有 mu 时获取。
	sampling               sync.Mutex
	snap                   atomic.Pointer[routeSnapshot]
	cfg                    config.Config
	routes                 *routing.Table
	generation             uint64
	nextID                 uint64
	active                 map[uint64]connection
	connected              map[string]uint64
	tcpOutboundFailed      map[string]uint64
	tcpOutboundRelayFailed map[string]uint64
	udp                    *session.UDP
	kernelUDPDrops         func() (uint64, error)
	captureUDPDrops        func() (uint64, error)
	captureStats           func() any
	captureGuard           atomic.Pointer[capture.Guard]
	dns                    *dnsengine.Engine
	statsStore             *stats.Store
	statsTimer             chan struct{}
	store                  geodata.Store
	geo                    geodata.Manifest
	geoTimer               chan struct{}
}
