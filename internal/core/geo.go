package core

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/dnsengine"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/geosite"
	"proxy.local/m0/internal/logging"
	"proxy.local/m0/internal/routing"
)

type restartRequired string

func (field restartRequired) Error() string {
	return fmt.Sprintf("%s 已变更，请执行 proxy restart 使配置生效", string(field))
}

func restartField(old, next config.Config) restartRequired {
	switch {
	case old.Web.Enabled != next.Web.Enabled:
		return "web.enabled"
	case old.Web.Enabled && old.Web.Listen != next.Web.Listen:
		return "web.listen"
	case old.Service.StatusGroup != next.Service.StatusGroup:
		return "service.status_group"
	case !reflect.DeepEqual(old.Capture, next.Capture):
		return "capture"
	case !reflect.DeepEqual(old.Listeners, next.Listeners):
		return "listeners"
	case old.DNS.Enabled != next.DNS.Enabled:
		return "dns.enabled"
	case !reflect.DeepEqual(old.DNS.Listen, next.DNS.Listen):
		return "dns.listen"
	case old.Stats.IsEnabled() != next.Stats.IsEnabled():
		return "stats.enabled"
	case old.Stats.IsEnabled() && old.Stats.Persist.IsEnabled() != next.Stats.Persist.IsEnabled():
		return "stats.persist.enabled"
	case old.Stats.IsEnabled() && old.Stats.Persist.IsEnabled() && old.Stats.Persist.File != next.Stats.Persist.File:
		return "stats.persist.file"
	case capture.ValidateUpstreamReload(next.Capture, old.Outbounds, next.Outbounds) != nil:
		return "outbounds（上游地址与防回环规则）"
	}
	return ""
}

func (s *state) stopping() error {
	if s.lifecycle != nil {
		return s.lifecycle.Err()
	}
	return nil
}

func (s *state) reload(path string) (generation uint64, err error) {
	s.updates.Lock()
	defer s.updates.Unlock()
	stage := "stopping"
	defer func() {
		if err != nil {
			logging.Debugf("配置重载失败 generation=%d stage=%s", s.generation, stage)
		}
	}()
	if err := s.stopping(); err != nil {
		return 0, err
	}
	stage = "read_config"
	source, err := config.ReadSnapshot(path, s.configSnapshot)
	if err != nil {
		return 0, err
	}
	cfg := source.Config
	stage = "restart_required"
	if field := restartField(s.cfg, cfg); field != "" {
		return 0, field
	}
	stage = "prepare_policy"
	routes, dns, err := s.prepare(cfg, s.geo)
	if err != nil {
		return 0, err
	}
	if s.applyAutostart != nil {
		stage = "apply_autostart"
		if err := s.applyAutostart(cfg.Service.Autostart); err != nil {
			routes.Close()
			dns.Close()
			return 0, err
		}
	}
	stage = "stopping"
	if err := s.stopping(); err != nil {
		routes.Close()
		dns.Close()
		return 0, err
	}
	generation = s.publish(cfg, routes, dns, s.geo)
	s.configSnapshot = source
	_, _ = logging.SetConfiguredLevel(cfg.Log)
	logging.Infof("configuration reloaded (generation=%d, log=%s)", generation, cfg.Log)
	return generation, nil
}

func (s *state) prepare(cfg config.Config, manifest geodata.Manifest) (*routing.Table, *dnsengine.Engine, error) {
	effective := s.store.Apply(cfg, manifest)
	routes, err := routing.Open(effective.Routing)
	if err != nil {
		return nil, nil, err
	}
	dns, err := dnsengine.Prepare(effective.DNS, capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive), effective.Outbounds)
	if err != nil {
		routes.Close()
		return nil, nil, err
	}
	return routes, dns, nil
}

func (s *state) publish(cfg config.Config, routes *routing.Table, dns *dnsengine.Engine, manifest geodata.Manifest) uint64 {
	if dns != nil {
		s.dns.Replace(dns)
	}
	s.mu.Lock()
	old := s.routes
	intervalChanged := s.cfg.Geo.Interval != cfg.Geo.Interval
	statsPolicyChanged := s.cfg.Stats.Persist.RetentionDays != cfg.Stats.Persist.RetentionDays ||
		s.cfg.Stats.Persist.SyncInterval != cfg.Stats.Persist.SyncInterval
	s.cfg, s.routes, s.geo = cfg, routes, manifest
	s.generation++
	generation := s.generation
	s.snap.Store(s.buildRouteSnapshot(cfg, routes, generation))
	s.mu.Unlock()
	if intervalChanged {
		select {
		case s.geoTimer <- struct{}{}:
		default:
		}
	}
	if statsPolicyChanged && s.statsStore != nil {
		s.statsStore.UpdatePolicy(cfg.Stats.Persist.RetentionDays, cfg.Stats.Persist.SyncInterval, time.Now())
		select {
		case s.statsTimer <- struct{}{}:
		default:
		}
	}
	old.Close()
	return generation
}

type geoStatus struct {
	Generation      uint64    `json:"generation"`
	GeoIP           string    `json:"geoip_sha256,omitempty"`
	GeoSite         string    `json:"geosite_sha256,omitempty"`
	PreviousGeoIP   string    `json:"previous_geoip_sha256,omitempty"`
	PreviousGeoSite string    `json:"previous_geosite_sha256,omitempty"`
	Updated         time.Time `json:"updated_at"`
}

func (s *state) geoStatus() geoStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return geoStatus{s.generation, s.geo.Current.GeoIP.SHA256, s.geo.Current.GeoSite.SHA256, s.geo.Previous.GeoIP.SHA256, s.geo.Previous.GeoSite.SHA256, s.geo.Updated}
}

func (s *state) updateGeo(ctx context.Context) (geoStatus, error) {
	s.updates.Lock()
	defer s.updates.Unlock()
	if err := ctx.Err(); err != nil {
		return geoStatus{}, err
	}
	cfg, before := s.cfg, s.geo
	next := before
	defer func() { s.store.Prune(s.geo) }()
	var err error
	next, err = s.store.Stage(ctx, cfg.Geo, before, s.dns.Dialer(capture.Dialer(cfg.Capture, cfg.Network.TCPKeepAlive)))
	if err != nil {
		return geoStatus{}, err
	}
	if next == before {
		return s.geoStatus(), nil
	}
	effective := s.store.Apply(cfg, next)
	if next.Current.GeoSite != before.Current.GeoSite && effective.DNS.GeoSiteFile != "" {
		if err := geosite.Validate(effective.DNS.GeoSiteFile); err != nil {
			return geoStatus{}, err
		}
	}
	routes, dns, err := s.prepare(cfg, next)
	if err != nil {
		return geoStatus{}, err
	}
	if err := ctx.Err(); err != nil {
		routes.Close()
		dns.Close()
		return geoStatus{}, err
	}
	if err := s.store.Commit(next); err != nil {
		routes.Close()
		dns.Close()
		return geoStatus{}, err
	}
	s.publish(cfg, routes, dns, next)
	if s.runtimeDirectory != "" {
		s.store.PruneLegacy(s.runtimeDirectory, next)
	}
	return s.geoStatus(), nil
}

func (s *state) autoGeo(ctx context.Context) {
	for {
		s.mu.Lock()
		interval := s.cfg.Geo.Interval
		s.mu.Unlock()
		var deadline <-chan time.Time
		var timer *time.Timer
		if interval > 0 {
			timer = time.NewTimer(interval)
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		case <-s.geoTimer:
			if timer != nil {
				timer.Stop()
			}
		case <-deadline:
			if _, err := s.updateGeo(ctx); err != nil && ctx.Err() == nil {
				logging.Warnf("geo update: %v", err)
			}
		}
	}
}
