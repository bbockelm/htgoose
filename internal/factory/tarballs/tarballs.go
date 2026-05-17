// Package tarballs is the factory's HTCondor-release tarball catalog
// and selector. Replaces the single HTGOOSE_FACTORY_CONDOR_TARBALL
// knob with a content-addressed cache + per-platform selection so
// glideins on heterogeneous workers (a mix of RHEL 9 / Ubuntu 22 /
// aarch64 / x86_64 nodes) each receive a tarball that runs on them.
//
// Pieces:
//
//   - Tarball / Platform / Match (this file): the on-disk + on-wire
//     model. Selection runs against a slice of Tarball.
//   - Selector (selector.go): the pure "given platform + candidates,
//     which tarball wins?" function. Tested as a pure function;
//     never touches sql / disk.
//   - Storage (storage.go): content-addressed filesystem cache. One
//     file per sha256 under <root>/<sha256[:16]>.tar.gz.
//   - Store (store.go): SQLite CRUD on factory_condor_tarballs.
//   - Fetcher (fetcher.go): ingestion adapters (URL, local path,
//     direct upload body).
//   - Upstream (upstream.go): periodic scraper of the HTCSS download
//     server; stubbed today (research.cs.wisc.edu mirror is down at
//     the time of this writing) but wired so flipping a config knob
//     turns it on once the mirror is healthy again.
//
// Why split this into its own package: the catalog has two callers
// (the factory HTTP API and the daemon-internal scheduler that
// preloads tarballs from the upstream scraper). Keeping selection +
// storage out of the top-level factory package lets both call into
// the same primitives without circular imports.
package tarballs

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Tarball is one cached HTCondor release tarball. Fields below
// match the schema (factory_condor_tarballs); the package never
// reaches outside its Store for these values.
type Tarball struct {
	ID             string
	CondorVersion  string // e.g. "23.0.10"
	OSID           string // /etc/os-release ID; "" = OS-agnostic
	OSVersionID    string // /etc/os-release VERSION_ID; "" = any
	Arch           string // "x86_64" | "aarch64" | "ppc64le"
	Variant        string // "stripped" | "full" | ""
	SHA256         string
	SizeBytes      int64
	Filename       string
	SourceURL      string
	SourceKind     string // "upload" | "url" | "path" | "upstream"
	StoragePath    string
	AddedAt        time.Time
	AddedBy        string
}

// Platform is the agent-supplied description of the worker the
// tarball will run on. The agent fills this from /etc/os-release
// and uname; the factory never trusts these fields beyond passing
// them through the selector — the worker still verifies the
// returned tarball's sha256 before extraction.
type Platform struct {
	// Arch is the kernel architecture ("x86_64", "aarch64", …).
	// MUST be set; the selector refuses to match across arches.
	Arch string

	// OSID mirrors /etc/os-release ID ("almalinux", "rhel",
	// "ubuntu", "debian", "rocky"). May be empty on minimal
	// containers / non-systemd hosts; the selector then falls
	// back to OS-agnostic builds.
	OSID string

	// OSVersionID mirrors /etc/os-release VERSION_ID ("9",
	// "9.4", "22.04"). The selector treats this as a hint, not
	// a hard requirement — a 9.4 worker accepts a 9.0 build, but
	// never a 10 build.
	OSVersionID string

	// PreferredVariant is "stripped" | "full" | "" — the selector
	// applies it as a tie-breaker only. Empty defaults to
	// preferring "stripped" (smaller download).
	PreferredVariant string

	// RequestedCondorVersion, when set, narrows the selector to
	// exactly that version string. Empty means "newest you have."
	RequestedCondorVersion string
}

// Match is what the selector returns: the picked Tarball plus a
// machine-readable reason so the agent's logs (and our debug UI)
// can explain *why* a specific tarball was chosen even when the
// platform was an inexact fit.
type Match struct {
	Tarball Tarball
	// Reason is one of the MatchReason* constants below. Stable
	// strings — the UI and CLI render them directly.
	Reason MatchReason
	// Compromise describes what was less-than-perfect about this
	// match. Empty when Reason == MatchReasonExact. Free-form text;
	// the selector's job is to be honest with the operator.
	Compromise string
}

type MatchReason string

const (
	// MatchReasonExact: every field of the platform matched a
	// catalog entry (arch + os_id + os_version_id all align).
	MatchReasonExact MatchReason = "exact"

	// MatchReasonOSVersionOlder: same arch + os_id, but the
	// selector had to pick a tarball built for an older
	// os_version_id than the worker reports. Common in steady-
	// state operation (workers get OS patches faster than the
	// factory operator uploads new tarballs).
	MatchReasonOSVersionOlder MatchReason = "os-version-older"

	// MatchReasonOSGeneric: no per-OS build exists; the selector
	// fell back to an OS-agnostic tarball (empty os_id). Less
	// preferred than a same-OS-but-older-version match but more
	// preferred than failing the select.
	MatchReasonOSGeneric MatchReason = "os-generic"

	// MatchReasonLegacySingleTarball: the catalog was empty and the
	// daemon fell back to the legacy HTGOOSE_FACTORY_CONDOR_TARBALL
	// shim. The shim returns the same bytes regardless of platform
	// — fine for single-platform deployments, suboptimal for mixed
	// fleets. Operators see this reason as a hint to populate the
	// catalog.
	MatchReasonLegacySingleTarball MatchReason = "legacy-single-tarball"
)

// ErrNoMatch is what the selector returns when no candidate is
// acceptable. The wrapping HTTP layer turns this into a 404 with a
// human-readable explanation so an operator debugging an under-
// resourced catalog sees what's missing.
var ErrNoMatch = errors.New("tarballs: no compatible tarball in catalog")

// Validate checks a Platform has the minimum fields the selector
// needs. Cheap; the HTTP layer calls it before consulting the
// catalog so the operator gets a 400 instead of a 404 when the
// agent forgot to set Arch.
func (p Platform) Validate() error {
	if strings.TrimSpace(p.Arch) == "" {
		return fmt.Errorf("tarballs: Platform.Arch is required")
	}
	return nil
}

// Normalize lower-cases and trims the fields so the selector can
// compare with == instead of strings.EqualFold on every row. Done
// once at the HTTP layer's edge.
func (p Platform) Normalize() Platform {
	return Platform{
		Arch:                   strings.ToLower(strings.TrimSpace(p.Arch)),
		OSID:                   strings.ToLower(strings.TrimSpace(p.OSID)),
		OSVersionID:            strings.TrimSpace(p.OSVersionID),
		PreferredVariant:       strings.ToLower(strings.TrimSpace(p.PreferredVariant)),
		RequestedCondorVersion: strings.TrimSpace(p.RequestedCondorVersion),
	}
}
