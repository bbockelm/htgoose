-- +goose Up
-- +goose StatementBegin

-- Add `kind` to factories so the control loop can route per-Factory
-- to the right Dispatcher implementation:
--
--   kind="agent"       — write to factory_tasks; remote htgoose-agent
--                        picks up and submits directly to a site batch
--                        system. This is the existing path; the
--                        DEFAULT keeps every legacy row working.
--
--   kind="glideinwms"  — mint a SciToken, build a glideclient ad, and
--                        advertise it to a remote glideFactory.py
--                        daemon. The factory decrypts the ad, writes
--                        the bytes to its client-proxies dir, and
--                        grid-submits the glidein to a CE on htgoose's
--                        behalf. Wires in the chain proven by
--                        TestGlideFactoryDaemon_GridSubmission_SciTokenToCE.
--
-- CHECK constraint pinned at INSERT time. SQLite checks new rows; old
-- rows backfilled with the default pass automatically. Adding more
-- kinds later means a fresh migration.

ALTER TABLE factories
  ADD COLUMN kind TEXT NOT NULL DEFAULT 'agent'
    CHECK (kind IN ('agent', 'glideinwms'));

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE factories DROP COLUMN kind;
-- +goose StatementEnd
