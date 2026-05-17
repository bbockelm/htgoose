//go:build !embed_frontend

package webui

import "io/fs"

// DistFS returns nil when the frontend is not embedded.
func DistFS() (fs.FS, error) { return nil, nil }

// IsEmbedded reports whether the frontend is compiled into this binary.
func IsEmbedded() bool { return false }
