-- +goose Up
-- +goose StatementBegin

-- factory_tasks: bulk work the factory wants a specific agent to do.
-- The agent pulls (no factory push), one task at a time per client,
-- so the factory side can rate-limit globally and per-target by
-- controlling how fast tasks are enqueued. Initially: submit_test.
CREATE TABLE factory_tasks (
  id           TEXT NOT NULL PRIMARY KEY,
  client_id    TEXT NOT NULL REFERENCES factory_remote_clients(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL,                           -- 'submit_test', later 'submit_glidein'
  payload      TEXT NOT NULL DEFAULT '{}',              -- factory-side JSON
  status       TEXT NOT NULL DEFAULT 'pending',         -- pending | claimed | done | failed
  result       TEXT NOT NULL DEFAULT '{}',              -- agent-side JSON
  error        TEXT NOT NULL DEFAULT '',
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  claimed_at   TEXT,
  finished_at  TEXT
);
CREATE INDEX idx_factory_tasks_client_pending
  ON factory_tasks(client_id, status, created_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS factory_tasks;
-- +goose StatementEnd
