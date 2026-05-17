-- +goose Up
-- +goose StatementBegin

-- proxy_jump holds an OpenSSH-style ProxyJump spec: a comma-separated
-- list of [user@]host[:port] hops. Empty = dial directly. Each hop is
-- offered the same auth methods as the final target (SSH agent, stored
-- key, stored password, keyboard-interactive) — splitting per-hop
-- credentials would be a future schema extension.
ALTER TABLE factory_targets ADD COLUMN proxy_jump TEXT NOT NULL DEFAULT '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- SQLite supports DROP COLUMN as of 3.35; the bundled pure-Go driver
-- (glebarez/sqlite) is new enough. If a future downgrade needs to
-- preserve data on an older binary, do a copy-table dance instead.
ALTER TABLE factory_targets DROP COLUMN proxy_jump;
-- +goose StatementEnd
