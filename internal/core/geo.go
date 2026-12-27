package core

import (
	"context"
	"time"

	"proxy.local/m0/internal/capture"
	"proxy.local/m0/internal/geosite"
	"proxy.local/m0/internal/logging"
)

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
