-- +goose Up
-- +goose StatementBegin

-- Users and identities (swamp pattern, adapted for SQLite).
-- A user is the durable account; one identity row per (issuer,subject)
-- pair links them to an external OIDC subject. The well-known
-- "dev"/"dev-admin" identity is created at startup in demo mode and is
-- the only way the dev login URL grants admin access.
CREATE TABLE users (
    id           TEXT NOT NULL PRIMARY KEY,         -- UUIDv4
    display_name TEXT NOT NULL DEFAULT '',
    email        TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'active',    -- active | suspended | deactivated
    last_login   TEXT,                              -- RFC3339, nullable
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE user_identities (
    id              TEXT NOT NULL PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer          TEXT NOT NULL,
    subject         TEXT NOT NULL,
    email           TEXT NOT NULL DEFAULT '',
    display_name    TEXT NOT NULL DEFAULT '',
    idp_name        TEXT NOT NULL DEFAULT '',
    access_token    TEXT,
    refresh_token   TEXT,
    token_expires_at TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE(issuer, subject)
);
CREATE INDEX idx_user_identities_user ON user_identities(user_id);

CREATE TABLE user_roles (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    TEXT NOT NULL,
    PRIMARY KEY (user_id, role)
);

-- Browser sessions. Only the SHA-256 of the random session token is
-- stored; the raw token lives in the user's cookie.
CREATE TABLE sessions (
    token_hash TEXT NOT NULL PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at TEXT NOT NULL
);
CREATE INDEX idx_sessions_user ON sessions(user_id);

-- GlideinWMS-frontend model. A "group" defines a set of schedds and a
-- job-query expression that produces the pressure signal, paired with a
-- set of factories that can satisfy that pressure.
CREATE TABLE groups (
    id              TEXT NOT NULL PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT NOT NULL DEFAULT '',
    -- Job-query constraint evaluated against each linked schedd. Default
    -- selects idle jobs (JobStatus==1) that aren't already targeted at
    -- another resource set.
    job_constraint  TEXT NOT NULL DEFAULT 'JobStatus == 1',
    -- Optional: requirements expression rewriter applied to the job ad
    -- when computing matchable resources. Empty = use the job's own
    -- Requirements verbatim.
    match_expr      TEXT NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE schedds (
    id              TEXT NOT NULL PRIMARY KEY,
    name            TEXT NOT NULL,            -- ScheddName, e.g. "schedd.example.org"
    address         TEXT NOT NULL DEFAULT '', -- sinful string; empty = look up via collector
    pool            TEXT NOT NULL DEFAULT '', -- optional explicit COLLECTOR_HOST
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE(name, pool)
);

CREATE TABLE group_schedds (
    group_id  TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    schedd_id TEXT NOT NULL REFERENCES schedds(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, schedd_id)
);

-- Factories: each row represents a remote glidein factory that can
-- provide a defined set of resource entry points. For the MVP we hold
-- the static entry-point metadata directly here; later we'll discover
-- entries by talking to the factory's collector.
CREATE TABLE factories (
    id              TEXT NOT NULL PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT NOT NULL DEFAULT '',
    endpoint        TEXT NOT NULL DEFAULT '', -- e.g. "factory.opensciencegrid.org"
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- A factory entry = one resource specification (site, CPU/memory shape,
-- arch/OS constraints, GPU availability, optional ClassAd attributes
-- as JSON). The frontend matches jobs against these to compute the
-- "where could this job land" view.
CREATE TABLE factory_entries (
    id              TEXT NOT NULL PRIMARY KEY,
    factory_id      TEXT NOT NULL REFERENCES factories(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    site            TEXT NOT NULL DEFAULT '',
    cpus            INTEGER NOT NULL DEFAULT 1,
    memory_mb       INTEGER NOT NULL DEFAULT 2048,
    disk_mb         INTEGER NOT NULL DEFAULT 10240,
    arch            TEXT NOT NULL DEFAULT 'X86_64',
    opsys           TEXT NOT NULL DEFAULT 'LINUX',
    -- Free-form ClassAd snippet (extra attributes for the synthetic
    -- machine ad we evaluate job Requirements against), e.g.
    -- "HasGPU = true\nGPUType = \"NVIDIA-H100\"".
    extra_classad   TEXT NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    UNIQUE(factory_id, name)
);

CREATE TABLE group_factories (
    group_id   TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    factory_id TEXT NOT NULL REFERENCES factories(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, factory_id)
);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS group_factories;
DROP TABLE IF EXISTS factory_entries;
DROP TABLE IF EXISTS factories;
DROP TABLE IF EXISTS group_schedds;
DROP TABLE IF EXISTS schedds;
DROP TABLE IF EXISTS groups;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS user_identities;
DROP TABLE IF EXISTS users;
-- +goose StatementEnd
