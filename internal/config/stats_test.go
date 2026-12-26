package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadStatsYAML(t *testing.T, extra string) (Config, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "proxy.yaml")
	body := `version: 1
outbounds:
  direct:
    type: direct
routing:
  rules:
    - outbound: direct
` + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return Load(path)
}

func TestStatsDefaults(t *testing.T) {
	cfg, err := loadStatsYAML(t, "")
	if err != nil {
		t.Fatalf("Load default config failed: %v", err)
	}
	if !cfg.Stats.IsEnabled() {
		t.Fatalf("expected stats.enabled default true")
	}
	if !cfg.Stats.Persist.IsEnabled() {
		t.Fatalf("expected stats.persist.enabled default true")
	}
	if cfg.Stats.Persist.RetentionDays != DefaultStatsPersistRetentionDays {
		t.Fatalf("retention_days=%d want %d", cfg.Stats.Persist.RetentionDays, DefaultStatsPersistRetentionDays)
	}
	if cfg.Stats.Persist.SyncInterval != DefaultStatsPersistSyncInterval {
		t.Fatalf("sync_interval=%s want %s", cfg.Stats.Persist.SyncInterval, DefaultStatsPersistSyncInterval)
	}
	if !filepath.IsAbs(cfg.Stats.Persist.File) || !strings.HasSuffix(filepath.ToSlash(cfg.Stats.Persist.File), "/data/stats.dat") {
		t.Fatalf("unexpected resolved stats.persist.file=%q", cfg.Stats.Persist.File)
	}
}

func TestStatsValidation(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr bool
	}{
		{
			name: "zero sync interval allowed",
			yaml: "stats:\n  persist:\n    sync_interval: 0s\n    retention_days: 14\n",
		},
		{
			name: "disabled stats ignores persist file",
			yaml: "stats:\n  enabled: false\n  persist:\n    file: \"\"\n",
		},
		{
			name: "disabled persist allows empty file",
			yaml: "stats:\n  persist:\n    enabled: false\n    file: \"\"\n",
		},
		{
			name:    "retention too small",
			yaml:    "stats:\n  persist:\n    retention_days: 0\n",
			wantErr: true,
		},
		{
			name:    "retention too large",
			yaml:    "stats:\n  persist:\n    retention_days: 31\n",
			wantErr: true,
		},
		{
			name:    "negative sync interval",
			yaml:    "stats:\n  persist:\n    sync_interval: -1m\n",
			wantErr: true,
		},
		{
			name:    "sync interval over 24h",
			yaml:    "stats:\n  persist:\n    sync_interval: 25h\n",
			wantErr: true,
		},
		{
			name:    "empty persist file when enabled",
			yaml:    "stats:\n  persist:\n    enabled: true\n    file: \"\"\n",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadStatsYAML(t, tc.yaml)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (cfg=%+v)", cfg.Stats)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.name == "zero sync interval allowed" && (cfg.Stats.Persist.SyncInterval != 0 || cfg.Stats.Persist.RetentionDays != 14) {
				t.Fatalf("unexpected stats config: %+v", cfg.Stats)
			}
		})
	}
}

func TestStatsCustomRelativePath(t *testing.T) {
	cfg, err := loadStatsYAML(t, "stats:\n  persist:\n    file: custom/history.dat\n    sync_interval: 10m\n")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Stats.Persist.SyncInterval != 10*time.Minute {
		t.Fatalf("sync_interval=%s want 10m", cfg.Stats.Persist.SyncInterval)
	}
	if !strings.HasSuffix(filepath.ToSlash(cfg.Stats.Persist.File), "/custom/history.dat") {
		t.Fatalf("unexpected file=%q", cfg.Stats.Persist.File)
	}
}
