// Package web serves the prebuilt Kaneo single-page application.
//
// The bundle is the upstream release artefact; only the runtime configuration
// placeholders baked into the JavaScript are rewritten so the SPA talks to
// this binary on the same origin.
package web

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// apiBase returns the JavaScript expression used for the API base URL.
// An explicit override wins; otherwise the SPA uses its own origin.
func substitutions(apiOverride, clientOverride string) []replacement {
	apiExpr := "(window.location.origin)"
	if apiOverride != "" {
		apiExpr = "(" + jsString(strings.TrimRight(apiOverride, "/")) + ")"
	}
	clientExpr := "(window.location.origin)"
	if clientOverride != "" {
		clientExpr = "(" + jsString(strings.TrimRight(clientOverride, "/")) + ")"
	}
	return []replacement{
		{old: "`KANEO_API_URL`", new: apiExpr},
		{old: "`KANEO_CLIENT_URL`", new: clientExpr},
		{old: "`KANEO_TURNSTILE_SITE_KEY`", new: `""`},
		{old: "`KANEO_SENTRY_DSN`", new: `""`},
	}
}

type replacement struct{ old, new string }

func jsString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func (r replacement) apply(in []byte) []byte {
	return bytes.ReplaceAll(in, []byte(r.old), []byte(r.new))
}

// Handler returns an http.Handler that serves the embedded SPA, rewriting
// configuration placeholders and falling back to index.html for client routes.
func Handler(apiOverride, clientOverride string) http.Handler {
	subs := substitutions(apiOverride, clientOverride)
	root, err := fs.Sub(distFS, "dist")
	if err != nil {
		panic(err)
	}
	files := http.FS(root)
	fileServer := http.FileServer(files)
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		clean := path.Clean("/" + req.URL.Path)
		name := strings.TrimPrefix(clean, "/")
		if name == "" {
			name = "index.html"
		}
		data, err := fs.ReadFile(root, name)
		if err != nil {
			// Client-side route: serve the shell.
			serveIndex(w, req, root, subs)
			return
		}
		if !shouldRewrite(name) {
			fileServer.ServeHTTP(w, req)
			return
		}
		for _, sub := range subs {
			data = sub.apply(data)
		}
		w.Header().Set("Content-Type", contentType(name))
		if name == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		_, _ = w.Write(data)
	})
}

func serveIndex(w http.ResponseWriter, req *http.Request, root fs.FS, subs []replacement) {
	data, err := fs.ReadFile(root, "index.html")
	if err != nil {
		http.NotFound(w, req)
		return
	}
	for _, sub := range subs {
		data = sub.apply(data)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(data)
}

func shouldRewrite(name string) bool {
	if name == "index.html" {
		return true
	}
	switch path.Ext(name) {
	case ".js", ".mjs":
		return true
	}
	return false
}

func contentType(name string) string {
	switch path.Ext(name) {
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".html":
		return "text/html; charset=utf-8"
	case ".json", ".webmanifest":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	default:
		return "application/octet-stream"
	}
}
