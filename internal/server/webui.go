package server

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// The web UI (web/) is built by Vite into webui/dist, which is checked in so
// `go install` needs no JavaScript toolchain; CI rebuilds it and fails when
// the checked-in copy differs (docs/adr/0018-web-ui-uses-javascript.md).
//
//go:embed all:webui/dist
var webFS embed.FS

// webDist is the built app: index.html, icon.svg and the hashed assets/.
var webDist, _ = fs.Sub(webFS, "webui/dist")

// SPARoutes are the app's own pages: each answers index.html, and the app's
// router draws the page from the URL.
var SPARoutes = []string{
	"GET /{$}",
	"GET /resources",
	"GET /resources/{id}",
	"GET /unexplained",
}

// webTypes are the content types of the files the build writes.
var webTypes = map[string]string{
	".js":    "text/javascript; charset=utf-8",
	".css":   "text/css; charset=utf-8",
	".woff2": "font/woff2",
	".svg":   "image/svg+xml",
}

// serveSPA answers the app's index.html. It is never cached, so a new binary's
// assets are picked up at once; the assets it names are cached for good,
// since their names carry a hash of their content.
func serveSPA(w http.ResponseWriter, _ *http.Request) {
	b, err := fs.ReadFile(webDist, "index.html")
	if err != nil {
		writeError(w, http.StatusNotFound, "the web UI was not built into this binary")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

// serveWebAsset answers one file of the build.
func serveWebAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	ct, known := webTypes[path.Ext(name)]
	b, err := fs.ReadFile(webDist, name)
	if err != nil || !known {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	w.Header().Set("Content-Type", ct)
	if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	_, _ = w.Write(b)
}
