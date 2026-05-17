-- +goose Up
-- +goose StatementBegin

-- customization_bundles: the library of customization tarballs the
-- operator has uploaded. Replaces (or layers on top of) the single
-- HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE config knob — when one row
-- is marked "active" via customization_bundle_active, that row
-- wins; when neither this table nor the config knob is set, the
-- glidein submit path runs without a customization step.
--
-- Storage is content-addressed (sha256 → file on disk) and shared
-- across rows. Two bundles with identical contents — e.g. a clone
-- the operator never edited — point at the same storage file; the
-- delete handler refcounts via CountReferencesToSHA before
-- removing the bytes.
--
-- Audit columns (created_by_*) record who built the bundle so the
-- "who broke prod with their bundle" question has a database
-- answer. We denormalise the username alongside the user id
-- because users can be renamed (and a deleted user row leaves the
-- id dangling); displaying the historical username is what the
-- operator actually wants.
CREATE TABLE customization_bundles (
    id                  TEXT NOT NULL PRIMARY KEY,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    filename            TEXT NOT NULL DEFAULT '',
    sha256              TEXT NOT NULL,
    size_bytes          INTEGER NOT NULL,
    storage_path        TEXT NOT NULL,
    cloned_from_id      TEXT,
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    created_by_user_id  TEXT NOT NULL DEFAULT '',
    created_by_username TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_customization_bundles_created
    ON customization_bundles (created_at DESC);
CREATE INDEX idx_customization_bundles_sha
    ON customization_bundles (sha256);

-- customization_bundle_active is the singleton pointer telling the
-- submit-glidein resolver which bundle to attach to outgoing
-- glideins. Hard-coded id check prevents a stray INSERT from
-- creating a second row.
--
-- Why a separate table (rather than an "active" boolean on
-- customization_bundles): exactly-one-active is awkward to enforce
-- with a column-level check; a singleton row with a FK is trivial.
-- It also gives us a place to record who *changed* the active
-- pointer + when, which is its own audit-worthy event distinct
-- from "who uploaded".
CREATE TABLE customization_bundle_active (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    bundle_id           TEXT NOT NULL REFERENCES customization_bundles(id) ON DELETE CASCADE,
    updated_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_by_user_id  TEXT NOT NULL DEFAULT '',
    updated_by_username TEXT NOT NULL DEFAULT ''
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE customization_bundle_active;
DROP TABLE customization_bundles;
-- +goose StatementEnd
