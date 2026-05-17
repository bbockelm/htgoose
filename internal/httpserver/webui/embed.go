//go:build embed_frontend

// Package webui serves the embedded Next.js static export. Build with
// `-tags embed_frontend` to include the frontend in the binary;
// without the tag, the dev variant in embed_dev.go returns a nil FS
// and the SPA handler responds with 404 (Next.JS can run separately
// at `next dev` during frontend iteration).
package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var content embed.FS

// DistFS returns the embedded frontend filesystem rooted at the export dir.
func DistFS() (fs.FS, error) {
	return fs.Sub(content, "dist")
}

// IsEmbedded reports whether the frontend is compiled into this binary.
func IsEmbedded() bool { return true }
