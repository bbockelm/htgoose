// Package archive holds the factory's "what happened" side of
// glideins: per-glidein encrypted log tarballs, plus the DB rows that
// describe them.
//
// Design layers:
//
//  1. Storage — a tiny put/get/delete interface over an opaque
//     key. The default impl writes to a local directory; an S3 or
//     other-blob-store impl can be added later without disturbing
//     callers. The interface deliberately doesn't hand back io.Seeker
//     or Stat: callers are streaming.
//
//  2. Service — the high-level facade. Takes a *factory.KEK already
//     scoped to "factory:logs", a storage backend, a store, and a
//     retention period. Handles the dance of "mint DEK → encrypt
//     tarball → write to storage → persist row" on the way in, and
//     the inverse on the way out. Public callers (HTTP handlers, the
//     retention cleaner) talk only to the service.
//
//  3. Tarball helpers — a "pack a directory into a gzipped tar
//     stream" helper for the agent side. Kept here so the agent's
//     action_archive_glidein_logs and the unit tests share one code
//     path; lives under archive/ because that's the only feature
//     that uses it.
package archive

import (
	"errors"
	"time"
)

// Archive is the canonical row in glidein_log_archives.
//
// WrappedDEK is the AES-GCM-sealed data-encryption key. The seal is
// performed under the *logs* KEK derived from the master via
// KEK.Derive("factory:logs"); WrappedDEK alone is useless without
// that subkey and the storage backend's blob.
type Archive struct {
	ID           string
	GroupID      string
	GroupName    string
	EntryID      string
	EntryName    string
	ResourceName string
	ClusterID    int
	ProcID       int
	FinalState   string

	StorageKey string
	WrappedDEK []byte
	SizeBytes  int64
	SHA256Hex  string

	CreatedAt time.Time
	ExpiresAt time.Time
}

// ErrNotFound is returned by the store and service when an archive
// id doesn't exist. Callers (HTTP handlers, cleaner) match on this
// to distinguish "404" from "real error".
var ErrNotFound = errors.New("archive: not found")

// LogsKEKLabel is the HKDF info string we derive the logs subkey
// with. Exported so the daemon's wiring code and tests use the
// same constant, never a stringly-typed copy.
const LogsKEKLabel = "factory:logs"

// DefaultRetentionDays is the system-wide default if the operator
// doesn't override it. 90 days mirrors the spec.
const DefaultRetentionDays = 90
