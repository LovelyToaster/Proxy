package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func buildTestReleaseMetadata(t *testing.T, version string, prerelease bool) ([]byte, []byte) {
	t.Helper()
	archiveName := "proxy-linux-arm64.tar.gz"
	archiveSum := strings.Repeat("b", 64)
	manifest := ReleaseManifest{
		Version:    version,
		Prerelease: prerelease,
		Artifacts: map[string]Artifact{
			"linux-arm64": {
				Archive:       archiveName,
				ArchiveSHA256: archiveSum,
				Files: map[string]string{
					"proxy": strings.Repeat("c", 64),
				},
			},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	checksums := archiveSum + "  " + archiveName + "\n" + sha256HexBytes(manifestBytes) + "  release-manifest.json\n"
	return manifestBytes, []byte(checksums)
}

func TestCheckDevBuildFallsBackToPrereleaseWhenNoStable(t *testing.T) {
	manifestBytes, checksumsBytes := buildTestReleaseMetadata(t, "v0.1.0-rc.3", true)
	atomXML := `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <link rel="alternate" type="text/html" href="https://github.com/LovelyToaster/Proxy/releases/tag/v0.1.0-rc.3"/>
  </entry>
</feed>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/LovelyToaster/Proxy/releases/latest/download/checksums.txt":
			http.NotFound(w, r)
		case "/LovelyToaster/Proxy/releases.atom":
			_, _ = w.Write([]byte(atomXML))
		case "/LovelyToaster/Proxy/releases/download/v0.1.0-rc.3/checksums.txt":
			_, _ = w.Write(checksumsBytes)
		case "/LovelyToaster/Proxy/releases/download/v0.1.0-rc.3/release-manifest.json":
			_, _ = w.Write(manifestBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origBase := githubBaseURL
	githubBaseURL = srv.URL
	t.Cleanup(func() { githubBaseURL = origBase })

	var progress bytes.Buffer
	client := NewClient(srv.Client())
	res, err := client.Check(context.Background(), Options{
		Repo:           "LovelyToaster/Proxy",
		CurrentVersion: "0.1.0-dev",
		GOOS:           "linux",
		GOARCH:         "arm64",
		Progress:       &progress,
	})
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if res.TargetVersion != "v0.1.0-rc.3" || !res.UpdateAvailable {
		t.Fatalf("unexpected check result: %+v", res)
	}
	wantPrefix := srv.URL + "/LovelyToaster/Proxy/releases/download/v0.1.0-rc.3"
	if res.AssetURLs["_base"] != wantPrefix {
		t.Fatalf("AssetURLs[_base] = %q, want %q", res.AssetURLs["_base"], wantPrefix)
	}
	if !strings.Contains(progress.String(), "v0.1.0-rc.3") {
		t.Fatalf("expected fallback notice in progress, got %q", progress.String())
	}
}

func TestCheckStableVersionReportsNoStableRelease(t *testing.T) {
	atomXML := `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <link rel="alternate" type="text/html" href="https://github.com/LovelyToaster/Proxy/releases/tag/v0.1.0-rc.3"/>
  </entry>
</feed>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/LovelyToaster/Proxy/releases/latest/download/checksums.txt":
			http.NotFound(w, r)
		case "/LovelyToaster/Proxy/releases.atom":
			_, _ = w.Write([]byte(atomXML))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origBase := githubBaseURL
	githubBaseURL = srv.URL
	t.Cleanup(func() { githubBaseURL = origBase })

	client := NewClient(srv.Client())
	_, err := client.Check(context.Background(), Options{
		Repo:           "LovelyToaster/Proxy",
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "arm64",
	})
	if err == nil {
		t.Fatal("expected error when no stable release exists")
	}
	msg := err.Error()
	for _, want := range []string{"no stable release found", "v0.1.0-rc.3", "--prerelease"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error %q missing %q", msg, want)
		}
	}
}

func TestCheckDevBuildPrefersStableWhenAvailable(t *testing.T) {
	manifestBytes, checksumsBytes := buildTestReleaseMetadata(t, "v0.1.0", false)
	var atomHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/LovelyToaster/Proxy/releases/latest/download/checksums.txt":
			_, _ = w.Write(checksumsBytes)
		case "/LovelyToaster/Proxy/releases/latest/download/release-manifest.json":
			_, _ = w.Write(manifestBytes)
		case "/LovelyToaster/Proxy/releases.atom":
			atomHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	origBase := githubBaseURL
	githubBaseURL = srv.URL
	t.Cleanup(func() { githubBaseURL = origBase })

	client := NewClient(srv.Client())
	res, err := client.Check(context.Background(), Options{
		Repo:           "LovelyToaster/Proxy",
		CurrentVersion: "0.1.0-dev",
		GOOS:           "linux",
		GOARCH:         "arm64",
	})
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if res.TargetVersion != "v0.1.0" || !res.UpdateAvailable {
		t.Fatalf("unexpected check result: %+v", res)
	}
	if atomHits.Load() != 0 {
		t.Fatalf("expected releases.atom not to be requested, got %d hits", atomHits.Load())
	}
}
