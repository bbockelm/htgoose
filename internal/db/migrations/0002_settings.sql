-- +goose Up
-- +goose StatementBegin

-- Operator-facing global defaults. This is a flat key/value bag (no
-- schema enforcement on values) so we can add new knobs from the UI
-- without an SQL migration. Reserved keys, populated by the Settings
-- page:
--
--   target_pool         — collector host (sinful or host:port) every
--                         glidein joins after landing on a worker. The
--                         single biggest "where does my pool live?"
--                         answer for the operator.
--   trust_domain        — TRUST_DOMAIN advertised by tokens we mint
--                         and by glideins we provision.
--   pressure_refresh_s  — how often the UI auto-refreshes a group's
--                         pressure report. Default 30.
--
-- Anything else is fair game; the API does not enforce a vocabulary.
CREATE TABLE settings (
    key        TEXT NOT NULL PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS settings;
-- +goose StatementEnd
