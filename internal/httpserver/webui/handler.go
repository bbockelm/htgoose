package webui

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// NewSPAHandler returns an http.Handler that serves the embedded Next.js
// static export. With Next configured `output: "export"` and
// `trailingSlash: true` each route lives at `<route>/index.html` —
// resolution order is:
//
//  1. Exact-file match (catches /_next/static/<chunk>.js, /logos/*, etc).
//  2. <urlPath stripped of trailing slash>/index.html (handles
//     /factories, /factories/, /groups/new/, …).
//  3. <urlPath>.html (for legacy non-trailing-slash exports).
//  4. Next.js [param] dynamic-route rewrite: walk path segments,
//     replacing a literal directory with the `_` placeholder when
//     the literal dir is missing; final lookup is the resulting
//     `<…>/index.html`.
//  5. SPA fallback: top-level index.html, so deep links still hand
//     control to React.
//
// Without the embed_frontend build tag DistFS() returns nil and the
// handler 404s every request — `next dev` can be run separately for
// frontend iteration.
func NewSPAHandler() http.Handler {
	fsys, _ := DistFS()
	if fsys == nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Frontend not embedded in this build (run `next dev` separately or rebuild with -tags embed_frontend)", http.StatusNotFound)
		})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urlPath := strings.TrimPrefix(r.URL.Path, "/")
		if urlPath == "" {
			serveFile(w, r, fsys, "index.html")
			return
		}

		// 1. Exact static-asset match.
		if fileExists(fsys, urlPath) {
			serveFile(w, r, fsys, urlPath)
			return
		}

		// 2. Directory-index match (the trailingSlash:true layout).
		trimmed := strings.TrimSuffix(urlPath, "/")
		if trimmed != "" {
			candidate := trimmed + "/index.html"
			if fileExists(fsys, candidate) {
				serveFile(w, r, fsys, candidate)
				return
			}
		}

		// 3. Plain `.html` suffix (older Next exports without trailing
		// slashes; harmless when missing).
		if !strings.Contains(path.Base(urlPath), ".") {
			if fileExists(fsys, urlPath+".html") {
				serveFile(w, r, fsys, urlPath+".html")
				return
			}
		}

		// 4. Dynamic route rewrite ([param] → "_"). Walk segments
		// replacing literal dirs with `_` when needed; resolve to a
		// directory-index file.
		if resolved := resolveDynamicRoute(fsys, trimmed); resolved != "" {
			serveFile(w, r, fsys, resolved)
			return
		}

		// 5. SPA fallback — deep links land on the root page; the
		// React app reads window.location.pathname itself.
		serveFile(w, r, fsys, "index.html")
	})
}

// resolveDynamicRoute tries to map a clean URL path (no leading /, no
// trailing /) onto a Next.js export file. For each path segment it
// prefers a literal directory; failing that it tries the `_` wildcard
// directory Next generates for `[param]` routes. The final lookup is
// always `<resolved-dirs>/index.html`, since trailingSlash:true exports
// every page as an index.html inside its own directory.
func resolveDynamicRoute(fsys fs.FS, urlPath string) string {
	if urlPath == "" {
		return ""
	}
	segments := strings.Split(urlPath, "/")
	resolved := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		literalDir := strings.Join(append(resolved, seg), "/")
		wildcardDir := strings.Join(append(resolved, "_"), "/")
		switch {
		case dirExists(fsys, literalDir):
			resolved = append(resolved, seg)
		case dirExists(fsys, wildcardDir):
			resolved = append(resolved, "_")
		default:
			return ""
		}
	}
	if len(resolved) == 0 {
		return ""
	}
	candidate := strings.Join(resolved, "/") + "/index.html"
	if fileExists(fsys, candidate) {
		return candidate
	}
	return ""
}

func fileExists(fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return !st.IsDir()
}

func dirExists(fsys fs.FS, name string) bool {
	f, err := fsys.Open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.IsDir()
}

// serveFile rejects any path that wouldn't survive path.Clean unchanged
// (defence in depth — embed.FS itself rejects ".." but the gosec
// taint tracker doesn't know that).
func serveFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, name string) {
	if !isSafeEmbeddedPath(name) {
		http.NotFound(w, r)
		return
	}
	http.ServeFileFS(w, r, fsys, name) //nolint:gosec
}

func isSafeEmbeddedPath(name string) bool {
	if name == "" || strings.HasPrefix(name, "/") {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "//") || strings.ContainsRune(name, 0) {
		return false
	}
	return path.Clean(name) == name
}
