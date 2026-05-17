// Package version exposes build-time identification for htgoose binaries.
//
// The Version and Commit values are overridden via -ldflags in the Makefile;
// see the LDFLAGS variable there.
package version

var (
	Version = "dev"
	Commit  = "unknown"
)
