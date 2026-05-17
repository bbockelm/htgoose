-- +goose Up
-- +goose StatementBegin

-- Add the static-token credential path to frontend_user_pool.
-- The signing key (added in 0015) is still the production
-- credential, but for testing / early bring-up an operator can
-- paste a pre-minted IDTOKEN here instead; the daemon reuses
-- those bytes for every glidein.
--
-- Storage: same envelope encryption as signing_key_envelope —
-- base64 AES-GCM(KEK, raw_jwt_string). When both columns hold
-- a value the signing-key path wins at mint time (it gives us
-- per-glidein JTI + scoped subject, which the static path
-- cannot).
--
-- SQLite's ALTER TABLE ADD COLUMN is atomic and cheap; no
-- backfill needed because the column defaults to ''.

ALTER TABLE frontend_user_pool
  ADD COLUMN static_token_envelope TEXT NOT NULL DEFAULT '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- SQLite gained ALTER TABLE DROP COLUMN in 3.35 (March 2021);
-- modern build years past that.
ALTER TABLE frontend_user_pool DROP COLUMN static_token_envelope;
-- +goose StatementEnd
