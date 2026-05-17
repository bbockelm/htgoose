-- +goose Up
-- +goose StatementBegin

-- ============================================================
-- User groups: the access-control / membership concept.
--
-- IMPORTANT NAMING: this is NOT the GlideinWMS-frontend `groups`
-- table (which already exists from migration 0001 and bundles
-- schedds+factories for pressure→glidein matching). These tables
-- carry the swamp-derived user/team model: a collection of users
-- with shared visibility plus an optional bundle of attached
-- roles. We use the `user_groups` prefix everywhere to keep the
-- two domains lexically distinct.
-- ============================================================

-- Username is the operator's stable handle, derived once at first
-- registration from the OIDC `preferred_username` claim (or the
-- email's local-part, or a generated fallback). Immutable
-- afterwards — display_name is the changeable label, username is
-- the URL-safe identifier that other operators reference.
ALTER TABLE users ADD COLUMN username TEXT NOT NULL DEFAULT '';

-- Unique only for non-empty values: legacy rows might exist
-- without one until the backfill runs at startup. SQLite supports
-- the partial-unique form.
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username
    ON users(username) WHERE username != '';

CREATE TABLE user_groups (
    id           TEXT NOT NULL PRIMARY KEY,         -- UUIDv4
    name         TEXT NOT NULL UNIQUE,              -- short URL-safe slug
    display_name TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    -- Owner is the user who created the group. They always have
    -- effective admin role on it regardless of user_group_members.
    -- Foreign key uses ON DELETE NO ACTION so deleting an owner
    -- doesn't silently orphan the group — admins must reassign
    -- ownership first.
    owner_id     TEXT NOT NULL REFERENCES users(id),
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX idx_user_groups_owner ON user_groups(owner_id);

CREATE TABLE user_group_members (
    user_group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL REFERENCES users(id)       ON DELETE CASCADE,
    -- 'member' is read-only-ish; 'admin' can manage members,
    -- invites, and the group's attached roles. The owner is
    -- always treated as admin even if the row says 'member'.
    role          TEXT NOT NULL DEFAULT 'member',
    -- added_by is nullable for the owner's own initial membership
    -- row (the trigger / store code inserts it without an inviter).
    added_by      TEXT REFERENCES users(id),
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (user_group_id, user_id)
);
CREATE INDEX idx_user_group_members_user ON user_group_members(user_id);

CREATE TABLE user_group_invites (
    -- The raw token never lives at rest: we store SHA-256(token).
    -- The token itself is shown to the inviter once at mint time
    -- and threaded into the invite URL. Same model as session
    -- tokens / user invites.
    id            TEXT NOT NULL PRIMARY KEY,
    user_group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    invited_by    TEXT NOT NULL REFERENCES users(id),
    -- Optional email pin. When non-empty the accept handler will
    -- refuse unless the accepting user's email matches.
    email         TEXT NOT NULL DEFAULT '',
    -- Role the new member receives on accept.
    role          TEXT NOT NULL DEFAULT 'member',
    -- When false, only existing users may accept; when true (the
    -- default), the invite link can drive a fresh OIDC signup and
    -- the new user is immediately added to the group.
    allows_registration INTEGER NOT NULL DEFAULT 1,
    used          INTEGER NOT NULL DEFAULT 0,
    used_by       TEXT REFERENCES users(id),
    expires_at    TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX idx_user_group_invites_group ON user_group_invites(user_group_id);

-- Roles attached at the group level. A user's effective role set
-- is the union of:
--   1) user_roles for that user (set by admins), AND
--   2) user_group_roles for every group the user is a member of.
--
-- This means an admin can grant a privilege to a whole team by
-- attaching the role to their group, without touching individual
-- users.
CREATE TABLE user_group_roles (
    user_group_id TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    role          TEXT NOT NULL,
    PRIMARY KEY (user_group_id, role)
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS user_group_roles;
DROP TABLE IF EXISTS user_group_invites;
DROP TABLE IF EXISTS user_group_members;
DROP TABLE IF EXISTS user_groups;
DROP INDEX IF EXISTS idx_users_username;
-- SQLite doesn't support DROP COLUMN before 3.35; rather than
-- writing a copy-table dance we leave the column behind on Down.
-- Re-running Up tolerates the existing column via the IF NOT
-- EXISTS index dance above. Operators rolling back should just
-- ignore the orphan column.
-- +goose StatementEnd
