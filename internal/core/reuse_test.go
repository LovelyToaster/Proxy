package core

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"proxy.local/m0/internal/config"
	"proxy.local/m0/internal/geodata"
	"proxy.local/m0/internal/routing"
)

func TestReloadReusePreservesPublication(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	const base = "log: info\noutbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\n"
	if err := os.WriteFile(path, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	src, err := config.ReadSnapshot(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := routing.Open(src.Config.Routing)
	if err != nil {
		t.Fatal(err)
	}
	s := &state{cfg: src.Config, configSnapshot: src, routes: routes, store: geodata.ForConfig(path)}
	defer func() { s.routes.Close() }()
	calls := 0
	denied := errors.New("denied")
	s.applyAutostart = func(bool) error {
		calls++
		if calls == 2 {
			return denied
		}
		return nil
	}
	if g, err := s.reload(path); err != nil || g != 1 || s.routes == routes || s.configSnapshot != src || calls != 1 {
		t.Fatal("unchanged reload did not publish", g, err)
	}
	if err := os.WriteFile(path, []byte(base+"service: {autostart: true}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.reload(path); !errors.Is(err, denied) || s.configSnapshot != src || s.generation != 1 {
		t.Fatal("failed reload replaced source", err)
	}
	if g, err := s.reload(path); err != nil || g != 2 || s.configSnapshot == src || !s.cfg.Service.Autostart {
		t.Fatal("retry failed", g, err)
	}
}
