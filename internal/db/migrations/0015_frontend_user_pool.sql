-- +goose Up
-- +goose StatementBegin

-- frontend_user_pool: per-htgoose-instance signing key the
-- factory uses to mint glidein IDTOKENs on demand. The pool's
-- collector + trust domain live in the existing `settings`
-- table (target_pool, trust_domain) so the matcher side and
-- the minter side share a single source of truth; this table
-- holds only the bits that need envelope encryption.
--
-- The static_token_envelope column is added by migration 0016
-- (we keep 0015 stable so installs that already ran it land in
-- a predictable state; the ALTER lives in its own version).
--
-- Singleton enforcement: id is hard-coded via CHECK so a stray
-- INSERT can only place one row; UPSERT is the only sane write
-- path.
CREATE TABLE frontend_user_pool (
  id                    INTEGER PRIMARY KEY CHECK (id = 1),
  key_id                TEXT NOT NULL DEFAULT 'POOL',
  signing_key_envelope  TEXT NOT NULL DEFAULT '',
  updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS frontend_user_pool;
-- +goose StatementEnd
