package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxy.local/m0/internal/config"
)

func TestWebReloadRequiresRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	base := "outbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\n"
	if err := os.WriteFile(path, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &state{cfg: cfg, configPath: path, generation: 7, applyAutostart: func(bool) error { t.Fatal("autostart changed"); return nil }}
	if err := os.WriteFile(path, []byte(base+"web: {enabled: true, listen: '127.0.0.1:19876'}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"web.enabled", "web.listen"} {
		before := s.cfg.Web
		if err := s.Reload(); err == nil || !strings.Contains(err.Error(), field) || s.cfg.Web != before || s.generation != 7 {
			t.Fatal(field, err, s.cfg.Web)
		}
		s.cfg.Web = config.Web{Enabled: true, Listen: "127.0.0.1:19877"}
	}
}
