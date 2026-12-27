package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed static/* src/js/*.js src/css/*.css
var staticFS embed.FS

// 主模块和样式按文件名前缀拼接，CSS 层叠顺序与脚本初始化顺序均有意义。
func bundle(name, pattern string) string {
	paths, err := fs.Glob(staticFS, pattern)
	if err != nil || len(paths) == 0 {
		panic("missing asset parts: " + pattern)
	}
	var out strings.Builder
	for _, path := range append([]string{"static/" + name}, paths...) {
		data, err := staticFS.ReadFile(path)
		if err != nil {
			panic(err)
		}
		out.Write(data)
		out.WriteByte('\n')
	}
	return out.String()
}

// AssetHandler returns an http.Handler that serves embedded static assets with ETag validation.
func AssetHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		staticHandler().ServeHTTP(w, r)
	})
}

// 只有浏览器访问静态资源才需要拼接。内嵌文件只读，重载后可复用同一份内容及 ETag。
var staticHandler = sync.OnceValue(buildStaticHandler)

func buildStaticHandler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	etags := buildAssetETags(sub)
	bundles := map[string]string{"app.js": bundle("app.js", "src/js/*.js"), "style.css": bundle("style.css", "src/css/*.css")}
	for name, body := range bundles {
		sum := sha256.Sum256([]byte(body))
		etags[name] = `"` + hex.EncodeToString(sum[:8]) + `"`
	}
	fileServer := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if name == "" {
				name = "index.html"
			}
			if etag, ok := etags[name]; ok {
				w.Header().Set("ETag", etag)
				w.Header().Set("Cache-Control", "no-cache")
				if matchETag(r.Header.Get("If-None-Match"), etag) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
		}
		if body, ok := bundles[name]; ok {
			http.ServeContent(w, r, name, time.Time{}, strings.NewReader(body))
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func buildAssetETags(sub fs.FS) map[string]string {
	etags := make(map[string]string)
	_ = fs.WalkDir(sub, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, readErr := fs.ReadFile(sub, path)
		if readErr != nil {
			return nil
		}
		sum := sha256.Sum256(data)
		etags[path] = `"` + hex.EncodeToString(sum[:8]) + `"`
		return nil
	})
	return etags
}

func matchETag(header, target string) bool {
	if header == "" {
		return false
	}
	for _, part := range strings.Split(header, ",") {
		candidate := strings.TrimSpace(part)
		if candidate == "*" || candidate == target || strings.TrimPrefix(candidate, "W/") == target {
			return true
		}
	}
	return false
}
