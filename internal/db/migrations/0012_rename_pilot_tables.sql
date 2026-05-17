-- +goose Up
-- +goose StatementBegin

-- htgoose used to call its glidein lifecycle + log-archive tables
-- "pilot_*". We standardised on "glidein_*" across the codebase.
-- The Go code now exclusively queries glidein_log_archives and
-- glidein_lifecycles, so this migration brings the schema in line.
--
-- ALTER TABLE RENAME is atomic in SQLite and the indexes ride
-- along with the table (their internal table-reference rebases),
-- but SQLite has no ALTER INDEX RENAME. We drop and recreate so
-- the index names match the new table names — purely cosmetic
-- (EXPLAIN QUERY PLAN reads better) but worth doing while we're
-- here.

ALTER TABLE pilot_log_archives RENAME TO glidein_log_archives;
ALTER TABLE pilot_lifecycles   RENAME TO glidein_lifecycles;

DROP INDEX idx_pla_group_created;
DROP INDEX idx_pla_entry_created;
DROP INDEX idx_pla_expires;

DROP INDEX idx_pilot_lifecycles_state_created;
DROP INDEX idx_pilot_lifecycles_client;
DROP INDEX idx_pilot_lifecycles_group;
DROP INDEX idx_pilot_lifecycles_entry;

CREATE INDEX idx_gla_group_created
  ON glidein_log_archives(group_id, created_at);
CREATE INDEX idx_gla_entry_created
  ON glidein_log_archives(entry_id, created_at);
CREATE INDEX idx_gla_expires
  ON glidein_log_archives(expires_at);

CREATE INDEX idx_glidein_lifecycles_state_created
  ON glidein_lifecycles(state, created_at DESC);
CREATE INDEX idx_glidein_lifecycles_client
  ON glidein_lifecycles(client_id, state);
CREATE INDEX idx_glidein_lifecycles_group
  ON glidein_lifecycles(group_id, created_at DESC);
CREATE INDEX idx_glidein_lifecycles_entry
  ON glidein_lifecycles(entry_id, created_at DESC);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

DROP INDEX idx_glidein_lifecycles_entry;
DROP INDEX idx_glidein_lifecycles_group;
DROP INDEX idx_glidein_lifecycles_client;
DROP INDEX idx_glidein_lifecycles_state_created;

DROP INDEX idx_gla_expires;
DROP INDEX idx_gla_entry_created;
DROP INDEX idx_gla_group_created;

ALTER TABLE glidein_lifecycles   RENAME TO pilot_lifecycles;
ALTER TABLE glidein_log_archives RENAME TO pilot_log_archives;

CREATE INDEX idx_pilot_lifecycles_state_created
  ON pilot_lifecycles(state, created_at DESC);
CREATE INDEX idx_pilot_lifecycles_client
  ON pilot_lifecycles(client_id, state);
CREATE INDEX idx_pilot_lifecycles_group
  ON pilot_lifecycles(group_id, created_at DESC);
CREATE INDEX idx_pilot_lifecycles_entry
  ON pilot_lifecycles(entry_id, created_at DESC);

CREATE INDEX idx_pla_group_created
  ON pilot_log_archives(group_id, created_at);
CREATE INDEX idx_pla_entry_created
  ON pilot_log_archives(entry_id, created_at);
CREATE INDEX idx_pla_expires
  ON pilot_log_archives(expires_at);

-- +goose StatementEnd
