// Package webui serves the embedded single-page app.
//
// The app is built from web/ into dist/ (npm run build) before the Go
// binary is compiled. A binary built without it still works: the API and
// SCIM endpoints are served and the UI routes show a short notice.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var embedded embed.FS

// CSP for the app shell. Styles need 'unsafe-inline' for the style
// attributes the UI components set; scripts are same-origin files only.
// Service icons may be remote images.
const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: https: http:; font-src 'self' data:; connect-src 'self'; " +
	"object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

const notBuilt = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>bridgerr</title>
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body style="color-scheme: light dark; background: light-dark(#f8cdc8, #2c0c18); color: light-dark(#4a0e22, #fbdcd7); font: 1.0625rem/1.5 system-ui, sans-serif; max-width: 40rem; margin: 4rem auto; padding: 0 1.25rem">
<h1 style="font-size: 3rem; line-height: 1; letter-spacing: -0.04em">bridgerr is running</h1>
<p>This binary was built without the web UI. Build it with <code>npm ci &amp;&amp; npm run build</code>
in <code>web/</code> and compile again, or use the Nix package, which does both.</p>
<p>The API (<code>/api/v1</code>), sign-in (<code>/auth/login</code>) and SCIM (<code>/scim/v2</code>) endpoints work regardless.</p>
</body></html>
`

// Dist returns the built app, or nil when the binary has none.
func Dist() fs.FS {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		return nil
	}
	if _, err := fs.Stat(sub, "index.html"); err != nil {
		return nil
	}
	return sub
}

// Built reports whether the UI is part of this binary.
func Built() bool { return Dist() != nil }

// Handler serves the app: real files as they are, every other path the
// index page, so that client-side routes survive a reload.
func Handler() http.Handler {
	return handler(Dist())
}

func setSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
}

func handler(dist fs.FS) http.Handler {
	var index []byte
	var files http.Handler
	if dist != nil {
		index, _ = fs.ReadFile(dist, "index.html")
		files = http.FileServerFS(dist)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		setSecurityHeaders(w.Header())
		if dist == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(notBuilt))
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name != "" && name != "index.html" {
			if info, err := fs.Stat(dist, name); err == nil && !info.IsDir() {
				if strings.HasPrefix(name, "assets/") {
					// Vite puts a content hash into these names.
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				files.ServeHTTP(w, r)
				return
			}
			// A missing file is a 404, not the app: otherwise a stale
			// script URL would be answered with HTML.
			if path.Ext(name) != "" || strings.HasPrefix(name, "assets/") {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(index)
	})
}
