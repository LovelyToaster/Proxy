package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestReadSnapshotChecksContentAndPath(t *testing.T) {
	const text = "log: warn\noutbounds:\n  direct: {type: direct}\nrouting:\n  rules:\n    - outbound: direct\n"
	path := filepath.Join(t.TempDir(), "proxy.yaml")
	stamp := time.Unix(1700000000, 0)
	put := func(p, s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	put(path, text)
	first, err := ReadSnapshot(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if same, err := ReadSnapshot(path, first); err != nil || same != first {
		t.Fatal("unchanged file not reused", err)
	}
	other := filepath.Join(t.TempDir(), "proxy.yaml")
	put(other, text)
	second, err := ReadSnapshot(other, first)
	if err != nil || second == first || second.Config.DNS.Cache.Persist.File == first.Config.DNS.Cache.Persist.File {
		t.Fatal("wrong base directory", err)
	}
	put(path, strings.Replace(text, "warn", "info", 1))
	changed, err := ReadSnapshot(path, first)
	if err != nil || changed.Config.Log != "info" || first.Config.Log != "warn" {
		t.Fatal("same size and timestamp", err)
	}
	put(path, strings.Replace(text, "warn", "oops", 1))
	if _, err := ReadSnapshot(path, first); err == nil {
		t.Fatal("accepted invalid log level")
	}
	put(path, text+strings.Repeat(" ", 1<<20))
	if _, err := ReadSnapshot(path, first); !errors.Is(err, errConfigFile) {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSnapshot(path, first); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reused missing file", err)
	}
}
