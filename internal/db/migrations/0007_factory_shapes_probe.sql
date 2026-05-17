-- +goose Up
-- +goose StatementBegin

-- Latest probe report for each ssh-mode target. The remote agent runs
-- a fixed registry of probes on startup and POSTs the result here;
-- the JSON shape is opaque to the DB layer.
ALTER TABLE factory_targets ADD COLUMN last_probe_report TEXT NOT NULL DEFAULT '{}';
ALTER TABLE factory_targets ADD COLUMN last_probe_at TEXT;

-- A "shape" is one set of resource + submit knobs the operator wants
-- the factory to be able to ask for from this target. A target can
-- carry several shapes (e.g. "small interactive", "whole-node GPU").
CREATE TABLE factory_target_shapes (
  id           TEXT NOT NULL PRIMARY KEY,           -- UUIDv4
  target_id    TEXT NOT NULL REFERENCES factory_targets(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  description  TEXT NOT NULL DEFAULT '',
  enabled      INTEGER NOT NULL DEFAULT 1,

  -- 'slurm' | 'htcondor' | 'pbs' | 'lsf' | 'sge' | '' (unset)
  batch_system     TEXT NOT NULL DEFAULT '',
  -- Override the discovered submit binary (typically blank — derive
  -- from batch_system).
  submit_command   TEXT NOT NULL DEFAULT '',
  queue            TEXT NOT NULL DEFAULT '',
  cpus             INTEGER NOT NULL DEFAULT 1,
  memory_mb        INTEGER NOT NULL DEFAULT 2048,
  disk_mb          INTEGER NOT NULL DEFAULT 10240,
  gpus             INTEGER NOT NULL DEFAULT 0,
  whole_node       INTEGER NOT NULL DEFAULT 0,
  walltime_seconds INTEGER NOT NULL DEFAULT 86400,
  executable       TEXT NOT NULL DEFAULT '',
  working_dir      TEXT NOT NULL DEFAULT '',
  -- env / submit_args / extra are operator-controlled JSON blobs the
  -- factory forwards to the remote agent.
  env              TEXT NOT NULL DEFAULT '{}',
  submit_args      TEXT NOT NULL DEFAULT '[]',
  extra            TEXT NOT NULL DEFAULT '{}',
  -- Operator-set ceiling on simultaneously-queued glideins of this shape.
  concurrent_jobs  INTEGER NOT NULL DEFAULT 1,

  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  UNIQUE(target_id, name)
);
CREATE INDEX idx_factory_target_shapes_target ON factory_target_shapes(target_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS factory_target_shapes;
ALTER TABLE factory_targets DROP COLUMN last_probe_at;
ALTER TABLE factory_targets DROP COLUMN last_probe_report;
-- +goose StatementEnd
