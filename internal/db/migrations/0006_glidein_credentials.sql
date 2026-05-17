-- +goose Up
-- +goose StatementBegin

-- Credentials htgoose uses when requesting glideins from external
-- GlideinWMS factories. One row per (factory, optional entry_name)
-- pair; the matcher picks the most-specific credential when the
-- glidein-request path eventually fires (entry-scoped beats
-- factory-scoped).
--
-- Distinct from internal/factory's `factory_target_credentials`
-- which is for the user's pyglidein-style target/agent subsystem.
-- That table stores SSH key material; this one stores SciToken
-- material (raw tokens / signing keys / OAuth2 refresh tokens).
--
-- kind is one of:
--   'paste'        — secret_enc holds a raw SciToken string. Operator
--                    obtained it elsewhere; htgoose just stores and
--                    presents it.
--   'signing_key'  — secret_enc holds a PEM-encoded private key.
--                    htgoose signs a fresh JWT on demand using the
--                    public config (issuer, scope, lifetime, aud
--                    template). Per-entry audience is the strategic
--                    case: a stolen token can only be used against
--                    the one CE its aud claim names.
--   'oauth2'       — secret_enc holds a JSON blob with
--                    {client_secret, refresh_token}. Public config
--                    holds client_id, token_url, scopes,
--                    authorization_url. htgoose exchanges refresh
--                    for access on demand.
--
-- secret_enc is AES-GCM-sealed with the KEK at
-- HTGOOSE_CRED_KEK_FILE; payload format is `<12-byte-nonce><ciphertext+tag>`,
-- then base64-encoded for SQLite TEXT comfort.
CREATE TABLE glidein_credentials (
    id          TEXT NOT NULL PRIMARY KEY,
    factory_id  TEXT NOT NULL REFERENCES factories(id) ON DELETE CASCADE,
    entry_name  TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    secret_enc  TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_glidein_credentials_factory ON glidein_credentials(factory_id);
CREATE UNIQUE INDEX idx_glidein_credentials_unique
    ON glidein_credentials(factory_id, entry_name, kind);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS glidein_credentials;
-- +goose StatementEnd
