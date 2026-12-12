// Package ui serves the user interface embedded into the binary.
//
// The Vite build writes its output to dist/ during the image build and Go
// embeds it: at runtime there is exactly one artefact and no Node process.
//
// assets/ only holds the logo, favicons and the manifest.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
)

// The web interface is built from web/.
//
//go:embed all:dist
var distFS embed.FS

// assets holds logo, favicons and manifest. Vite copies them to dist/ during
// the build; the embed keeps them available without the Node stage.
//
//go:embed all:assets
var assets embed.FS

// Assets exposes the static files to tools outside the server.
func Assets() fs.FS {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	return sub
}

// Built reports whether the frontend is embedded into this binary. A source
// tree without a frontend build compiles and can be tested; only the
// interface itself is missing then.
func Built() bool {
	_, ok := builtUI()
	return ok
}

// builtUI returns the built frontend, if present.
func builtUI() (fs.FS, bool) {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return nil, false
	}

	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil, false
	}
	return sub, true
}

// missingBuildNotice explains what is missing instead of answering 404
// silently. A missing frontend build is a build error and should be
// recognisable as one.
const missingBuildNotice = `Zoneforge: the web interface was not built into this binary.

The directory internal/ui/dist contains no index.html. It is produced by the
web-build stage of the image build and copied into the Go stage from there.

The API under /api/v1 works regardless.
`

// Handler serves the embedded interface and falls back to index.html so that
// client-side routes survive a page reload.
func Handler() http.Handler {
	sub, ok := builtUI()
	if !ok {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(missingBuildNotice))
		})
	}

	files := http.FS(sub)
	fileServer := http.FileServer(files)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == "/" {
			fileServer.ServeHTTP(w, r)
			return
		}

		if f, err := files.Open(path); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}

		// Unknown path below the root: hand out the application shell rather
		// than a 404, but never for API paths - those are routed earlier.
		//
		// This is the server half of real addresses: /zones/01ARZ... is not a
		// file but must work when opened directly and when reloading.
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		fileServer.ServeHTTP(w, r2)
	})
}
