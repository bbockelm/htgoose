-- +goose Up
-- +goose StatementBegin

-- Soft-delete for users and user_groups. Hard DELETE is reserved
-- for admin-driven cleanup of truly-orphan rows; the day-to-day
-- "remove this user/group" path must mark instead of remove so
-- audit logs, owned-resource references, and existing foreign-
-- key constraints stay intact.
--
-- A NULL deleted_at means "alive"; a timestamp means "soft-
-- deleted at that moment". All visibility/lookup queries filter
-- on `deleted_at IS NULL` unless they're admin tooling explicitly
-- inspecting the graveyard.

ALTER TABLE users        ADD COLUMN deleted_at TEXT;
ALTER TABLE user_groups  ADD COLUMN deleted_at TEXT;

-- Partial indexes on the live subset. Anything that joins via
-- user_id or user_group_id and wants only the alive rows can
-- restrict to deleted_at IS NULL and SQLite will use the index
-- efficiently.
CREATE INDEX IF NOT EXISTS idx_users_alive
    ON users(id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_user_groups_alive
    ON user_groups(id) WHERE deleted_at IS NULL;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_user_groups_alive;
DROP INDEX IF EXISTS idx_users_alive;
-- SQLite < 3.35 can't drop columns. Operators rolling back leave
-- deleted_at behind; the column is harmless (defaults to NULL on
-- every insert from the older code path).
-- +goose StatementEnd
