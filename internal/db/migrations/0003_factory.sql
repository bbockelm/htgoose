-- +goose Up
-- +goose StatementBegin

-- Factory: batch-system "targets" that htgoose can submit glideins to via
-- a remote agent. Two modes (column `mode`):
--   ssh     — htgoose dials the target's login host(s) and runs the
--             agent there over a long-lived SSH session.
--   manual  — operator (or a one-time-use shell snippet) launches the
--             agent on the login node, which calls back to htgoose and
--             completes a device-code activation flow.
--
-- The creator column tracks the user_id that originally created the
-- target — it is shown in the web UI next to each row and used for
-- audit. Targets created out-of-band (CLI bootstrap) carry NULL.
CREATE TABLE factory_targets (
    id           TEXT NOT NULL PRIMARY KEY,            -- UUIDv4
    name         TEXT NOT NULL UNIQUE,
    description  TEXT NOT NULL DEFAULT '',
    mode         TEXT NOT NULL CHECK (mode IN ('ssh','manual')),
    enabled      INTEGER NOT NULL DEFAULT 1,
    creator_id   TEXT REFERENCES users(id) ON DELETE SET NULL,

    -- SSH-specific columns (NULL/empty for mode='manual').
    ssh_host     TEXT NOT NULL DEFAULT '',
    ssh_port     INTEGER NOT NULL DEFAULT 22,
    ssh_user     TEXT NOT NULL DEFAULT '',

    -- Free-form JSON for batch-system params (queue name, sbatch
    -- options, etc.). Schema TBD by the caller; we just hand it to the
    -- agent.
    batch_config TEXT NOT NULL DEFAULT '{}',

    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Per-target SSH credentials (private key, password, etc.). Encrypted
-- with a per-credential DEK, which is itself wrapped by the daemon's
-- KEK (lives in a separate file pointed to by HTGOOSE_FACTORY_KEK_FILE).
--
-- kind values:
--   private_key            — raw private-key bytes (OpenSSH or PEM)
--   private_key_passphrase — passphrase for an existing private key
--   password               — interactive/keyboard-interactive password
CREATE TABLE factory_target_credentials (
    id           TEXT NOT NULL PRIMARY KEY,
    target_id    TEXT NOT NULL REFERENCES factory_targets(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('private_key','private_key_passphrase','password')),
    -- DEK wrapped by KEK with AES-GCM(KEK, nonce, dek). nonce is
    -- prepended to the ciphertext (12 bytes).
    wrapped_dek  BLOB NOT NULL,
    -- Plaintext credential encrypted with AES-GCM(DEK, nonce, plaintext).
    -- nonce is prepended (12 bytes).
    payload      BLOB NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE(target_id, kind)
);

-- A remote_client is a single running instance of the htgoose remote
-- agent that has called back to us. SSH-mode clients are tied to a
-- target (`target_id`); manual-mode clients may also be tied to a
-- target once activation completes (or stay floating until an admin
-- assigns one).
CREATE TABLE factory_remote_clients (
    id              TEXT NOT NULL PRIMARY KEY,
    target_id       TEXT REFERENCES factory_targets(id) ON DELETE SET NULL,
    name            TEXT NOT NULL DEFAULT '',         -- hostname reported by client
    mode            TEXT NOT NULL,                    -- 'ssh' or 'manual'
    -- For manual clients: SHA-256 of the API key. The key itself is
    -- printed once at activation and never stored.
    api_key_hash    TEXT,
    status          TEXT NOT NULL DEFAULT 'pending', -- pending | online | offline | error
    last_seen       TEXT,                            -- RFC3339 of most recent heartbeat
    remote_user     TEXT NOT NULL DEFAULT '',        -- whoami on remote
    remote_host     TEXT NOT NULL DEFAULT '',        -- hostname on remote
    remote_os       TEXT NOT NULL DEFAULT '',        -- uname -s
    remote_arch     TEXT NOT NULL DEFAULT '',        -- uname -m
    agent_version   TEXT NOT NULL DEFAULT '',
    agent_checksum  TEXT NOT NULL DEFAULT '',        -- sha256 of staged binary
    -- Free-form status JSON the agent posts on each heartbeat (queue
    -- counts etc.).
    status_detail   TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX idx_factory_remote_clients_target ON factory_remote_clients(target_id);
CREATE INDEX idx_factory_remote_clients_status ON factory_remote_clients(status);

-- Device codes are one-shot activation tokens. A freshly launched
-- manual-mode agent posts /factory/clients/register with no auth,
-- receives a user_code (short display string) and a verification URL.
-- An admin approves the user_code in the web UI; the agent then polls
-- /factory/clients/activate (presenting its device_code) until the
-- code is in 'approved' state and receives a freshly-minted API key.
-- The API key hash is then written into factory_remote_clients.
CREATE TABLE factory_device_codes (
    device_code    TEXT NOT NULL PRIMARY KEY,        -- 256-bit random, URL-safe
    user_code      TEXT NOT NULL UNIQUE,             -- short e.g. "WDJB-MJHT"
    client_id      TEXT NOT NULL REFERENCES factory_remote_clients(id) ON DELETE CASCADE,
    status         TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | denied | consumed
    approved_by    TEXT REFERENCES users(id) ON DELETE SET NULL,
    target_id      TEXT REFERENCES factory_targets(id) ON DELETE SET NULL,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at     TEXT NOT NULL
);
CREATE INDEX idx_factory_device_codes_user_code ON factory_device_codes(user_code);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS factory_device_codes;
DROP TABLE IF EXISTS factory_remote_clients;
DROP TABLE IF EXISTS factory_target_credentials;
DROP TABLE IF EXISTS factory_targets;
-- +goose StatementEnd
