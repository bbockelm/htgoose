-- +goose Up
-- +goose StatementBegin

-- pilot_log_archives: the factory's record of every glidein whose
-- logs we kept. The actual encrypted tarball lives in an external
-- store (filesystem directory or S3); this row carries the index
-- + the wrapped DEK + the retention deadline.
--
-- Why a separate KEK for logs (vs the credentials KEK):
--   * blast radius — a leak of wrapped log DEKs cannot be turned
--     into a credential decryption attack and vice versa
--   * key rotation — we can roll just the logs KEK at retention
--     boundaries without touching live credentials.
-- The logs KEK is derived from the master KEK via HKDF (see
-- factory.KEK.Derive); only the wrapped DEK ends up in this row.
--
-- group_id / entry_id are intentionally NOT foreign keys. The
-- archive should outlive the group/entry that produced it — an
-- operator deleting a group/entry mid-cycle must not also delete
-- the audit trail. We keep them as plain TEXT and look up by
-- string in the listing endpoints.
CREATE TABLE pilot_log_archives (
  id              TEXT NOT NULL PRIMARY KEY,
  -- attribution
  group_id        TEXT NOT NULL DEFAULT '',
  group_name      TEXT NOT NULL DEFAULT '',
  entry_id        TEXT NOT NULL DEFAULT '',
  entry_name      TEXT NOT NULL DEFAULT '',
  -- glidein identity at the site
  resource_name   TEXT NOT NULL DEFAULT '',      -- GLIDEIN_ResourceName
  cluster_id      INTEGER NOT NULL DEFAULT 0,    -- site-side cluster
  proc_id         INTEGER NOT NULL DEFAULT 0,
  final_state     TEXT NOT NULL DEFAULT '',     -- 'Completed', 'Removed', 'Held', etc.
  -- payload pointer + crypto
  storage_key     TEXT NOT NULL,                -- opaque key (path / S3 key)
  wrapped_dek     BLOB NOT NULL,                -- AES-GCM(logs_KEK, DEK)
  size_bytes      INTEGER NOT NULL DEFAULT 0,
  sha256_hex      TEXT NOT NULL DEFAULT '',     -- of the encrypted tarball
  -- lifecycle
  created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  expires_at      TEXT NOT NULL                  -- retention deadline; cleaner uses this
);

-- One row per glidein/proc. We don't put a UNIQUE constraint on
-- (cluster_id, proc_id, entry_id) because the same agent might
-- archive a glidein more than once (e.g. retry after a partial
-- upload). The id stays the dedupe key.

CREATE INDEX idx_pla_group_created
  ON pilot_log_archives(group_id, created_at);
CREATE INDEX idx_pla_entry_created
  ON pilot_log_archives(entry_id, created_at);
CREATE INDEX idx_pla_expires
  ON pilot_log_archives(expires_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS pilot_log_archives;
-- +goose StatementEnd
