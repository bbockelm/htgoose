-- +goose Up
-- +goose StatementBegin

-- pilot_lifecycles: per-glidein state-machine row owned by the
-- factory. Created after a submit_glidein task posts back with
-- (cluster_id, schedd_address); the glidein_watcher control loop
-- polls the site schedd, advances the row, and when the glidein
-- reaches a terminal state enqueues an archive_glidein_logs task
-- against the same agent.
--
-- Why a separate table (vs. extending factory_tasks):
--   * tasks are short-lived units of work; a lifecycle outlives
--     the submit task by the duration of the glidein run (which
--     can be hours)
--   * the same row is observed by two different consumers
--     (the watcher polling, the UI listing) and is queried by
--     state — a dedicated index makes that cheap
--   * decoupling lets the watcher restart cleanly: on daemon
--     boot it walks every row in state='running' and picks up
--     where it left off, even for glideins whose submit tasks
--     have long since been finalised.
--
-- site_pool_token_* together envelope-encrypt the IDTOKEN the
-- agent presented when submitting the glidein. The watcher needs
-- the token to call Schedd.Query against the site schedd; we
-- protect it with the same master KEK that wraps target
-- credentials so a stolen sqlite file alone cannot impersonate
-- the agent.
CREATE TABLE pilot_lifecycles (
  id                      TEXT NOT NULL PRIMARY KEY,
  -- back-references
  submit_task_id          TEXT NOT NULL REFERENCES factory_tasks(id) ON DELETE CASCADE,
  client_id               TEXT NOT NULL REFERENCES factory_remote_clients(id) ON DELETE CASCADE,
  -- attribution (denormalised so the watcher and the UI don't
  -- have to join across multiple subsystems)
  group_id                TEXT NOT NULL DEFAULT '',
  group_name              TEXT NOT NULL DEFAULT '',
  entry_id                TEXT NOT NULL DEFAULT '',
  entry_name              TEXT NOT NULL DEFAULT '',
  resource_name           TEXT NOT NULL,
  -- where the job lives at the site
  cluster_id              INTEGER NOT NULL DEFAULT 0,
  proc_id                 INTEGER NOT NULL DEFAULT 0,
  schedd_address          TEXT NOT NULL DEFAULT '',
  site_pool_token_dek     BLOB,                          -- wrapped DEK
  site_pool_token_payload BLOB,                          -- enveloped IDTOKEN
  site_trust_domain       TEXT NOT NULL DEFAULT '',
  -- where the logs live on the agent's filesystem
  working_dir             TEXT NOT NULL DEFAULT '',
  -- state machine
  state                   TEXT NOT NULL DEFAULT 'running',
                          -- 'running' | 'completed' | 'held' | 'removed'
                          --   | 'archived' | 'failed' | 'abandoned'
  final_state             TEXT NOT NULL DEFAULT '',
                          -- HTCondor JobStatus text at the time we
                          -- noticed terminal: 'Completed', 'Held',
                          -- 'Removed', etc. Empty while running.
  last_polled_at          TEXT,
  finished_at             TEXT,
  archive_task_id         TEXT,                          -- archive_glidein_logs task
  archived_at             TEXT,
  error                   TEXT NOT NULL DEFAULT '',
  -- bookkeeping
  created_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at              TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- The watcher scans state='running' newest-first so a recent
-- glidein's "did it land?" is answered quickly even when the table
-- has thousands of rows.
CREATE INDEX idx_pilot_lifecycles_state_created
  ON pilot_lifecycles(state, created_at DESC);
CREATE INDEX idx_pilot_lifecycles_client
  ON pilot_lifecycles(client_id, state);
CREATE INDEX idx_pilot_lifecycles_group
  ON pilot_lifecycles(group_id, created_at DESC);
CREATE INDEX idx_pilot_lifecycles_entry
  ON pilot_lifecycles(entry_id, created_at DESC);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS pilot_lifecycles;
-- +goose StatementEnd
