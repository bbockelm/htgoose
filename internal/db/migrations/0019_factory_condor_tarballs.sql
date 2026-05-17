-- +goose Up
-- +goose StatementBegin

-- factory_condor_tarballs: the catalog of HTCondor release tarballs
-- the factory holds and serves to glideins. Replaces (or layers on
-- top of) the single HTGOOSE_FACTORY_CONDOR_TARBALL config knob.
--
-- The factory keeps a content-addressed cache of tarball bytes on
-- disk (one file per sha256), and one row here per cached tarball
-- with its platform metadata. When an agent asks for the "best"
-- tarball for its worker's platform, the selector picks the closest
-- match by (arch, os_id, os_version_id) and returns the URL the
-- worker should pull from.
--
-- Why platform metadata is split across discrete columns rather than
-- stuffed into a name: the selector has to do approximate matches
-- (RHEL 9.4 worker accepts a RHEL 9.0 build; never a RHEL 10 build),
-- which would mean parsing the filename on every select call. Pull
-- the parse cost into ingestion and the lookup is a single indexed
-- query.
--
-- os_id and os_version_id mirror /etc/os-release ID/VERSION_ID. An
-- empty os_id means "OS-agnostic" — typically a stripped build that
-- only relies on glibc, valid as a fallback when no per-OS build
-- exists. arch is the kernel arch ("x86_64", "aarch64", "ppc64le")
-- — must match exactly; the selector never falls back across arches.
--
-- variant is "stripped" (the most common tarball flavor, omits debug
-- symbols + sources) or "full" or "" for unknown. The selector
-- prefers stripped on ties (smaller download).

CREATE TABLE factory_condor_tarballs (
    id              TEXT NOT NULL PRIMARY KEY,
    condor_version  TEXT NOT NULL,             -- e.g. "23.0.10", "10.0.7"
    os_id           TEXT NOT NULL DEFAULT '',  -- /etc/os-release ID; "" means OS-agnostic
    os_version_id   TEXT NOT NULL DEFAULT '',  -- /etc/os-release VERSION_ID; "" means any
    arch            TEXT NOT NULL,             -- "x86_64" | "aarch64" | "ppc64le" | …
    variant         TEXT NOT NULL DEFAULT '',  -- "stripped" | "full" | ""
    sha256          TEXT NOT NULL UNIQUE,      -- hex; same value the worker verifies
    size_bytes      INTEGER NOT NULL,
    filename        TEXT NOT NULL,             -- original filename (Content-Disposition hint)
    source_url      TEXT NOT NULL DEFAULT '',  -- audit: where we fetched from
    source_kind     TEXT NOT NULL DEFAULT '',  -- "upload" | "url" | "path" | "upstream"
    storage_path    TEXT NOT NULL,             -- on-disk path of the cached bytes
    added_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    added_by        TEXT NOT NULL DEFAULT ''   -- user id / "upstream-scraper"
);

-- Hot path: SelectBest(arch, os_id, os_version_id) does a range scan
-- on (arch, os_id, os_version_id) and orders by version. The composite
-- index covers the WHERE and lets SQLite avoid a sort.
CREATE INDEX idx_factory_condor_tarballs_lookup
    ON factory_condor_tarballs (arch, os_id, os_version_id, condor_version DESC);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE factory_condor_tarballs;
-- +goose StatementEnd
