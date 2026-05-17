-- +goose Up
-- +goose StatementBegin

-- Replace the manually-curated group↔schedd link with a per-group
-- selection mode against the live collector. The old `schedds` and
-- `group_schedds` tables stay in the schema (so existing deployments
-- migrate without dropping rows) but the API surface no longer reads
-- from them — the matcher resolves schedds by querying the configured
-- target_pool's collector for Schedd ads.
--
-- schedd_mode is one of:
--   'all'         — every schedd the collector advertises.
--   'manual'      — only the names listed in schedd_names (JSON
--                   array of strings). Names not currently in the
--                   pool are still attempted (the schedd may be
--                   transiently down).
--   'expression'  — schedd_expression is passed as the QueryAds
--                   constraint, evaluated by the collector against
--                   each schedd ad.
ALTER TABLE groups ADD COLUMN schedd_mode TEXT NOT NULL DEFAULT 'all';
ALTER TABLE groups ADD COLUMN schedd_expression TEXT NOT NULL DEFAULT '';
ALTER TABLE groups ADD COLUMN schedd_names TEXT NOT NULL DEFAULT '[]';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- SQLite doesn't support DROP COLUMN before 3.35; the schema is
-- additive so down-migration is a no-op rather than a footgun.
SELECT 1;
-- +goose StatementEnd
