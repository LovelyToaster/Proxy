package config

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultStatsPersistFile          = "data/stats.dat"
	DefaultStatsPersistRetentionDays = 7
	DefaultStatsPersistSyncInterval  = time.Hour
	MaxStatsPersistRetentionDays     = 30
)

type Stats struct {
	Enabled *bool        `yaml:"enabled"`
	Persist StatsPersist `yaml:"persist"`
}

func (s Stats) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

type StatsPersist struct {
	Enabled       *bool         `yaml:"enabled"`
	File          string        `yaml:"file"`
	RetentionDays int           `yaml:"retention_days"`
	SyncInterval  time.Duration `yaml:"sync_interval"`
}

func (p StatsPersist) IsEnabled() bool {
	if p.Enabled == nil {
		return true
	}
	return *p.Enabled
}

func (s *Stats) resolvePaths(directory string) {
	s.Persist.File = strings.TrimSpace(s.Persist.File)
	if s.Persist.File != "" && !filepath.IsAbs(s.Persist.File) {
		s.Persist.File = filepath.Join(directory, s.Persist.File)
	}
}

func (s Stats) validate() error {
	if !s.IsEnabled() {
		return nil
	}
	if s.Persist.RetentionDays < 1 || s.Persist.RetentionDays > MaxStatsPersistRetentionDays {
		return errors.New("stats.persist.retention_days must be between 1 and 30")
	}
	if s.Persist.SyncInterval < 0 || s.Persist.SyncInterval > 24*time.Hour {
		return errors.New("stats.persist.sync_interval out of range")
	}
	if s.Persist.IsEnabled() && strings.TrimSpace(s.Persist.File) == "" {
		return errors.New("stats.persist.file cannot be empty when stats persistence is enabled")
	}
	return nil
}
