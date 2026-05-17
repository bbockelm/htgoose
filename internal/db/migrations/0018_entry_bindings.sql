-- +goose Up
-- +goose StatementBegin

-- entry_bindings: the link between a `groups.FactoryEntry` (the
-- logical pool topology operators set up) and the (target,
-- remote-client) pair the factory subsystem will actually run the
-- submission on. Plus the site-pool config the agent (or factory)
-- needs to register glideins back to.
--
-- One row per entry: the binding tells the control loop "send this
-- entry's glidein dispatches to this target/client, using these
-- site credentials." Empty bindings (target_id = NULL) are allowed
-- so an operator can stub one row, fill in pieces over time
-- through PUT updates, and only have the loop pick it up once it's
-- complete.
--
-- site_pool_token_envelope is the same AES-GCM(KEK, IDTOKEN_bytes)
-- envelope used elsewhere (frontend_user_pool.signing_key_envelope,
-- glidein_credentials.secret_enc). NEVER stored in plaintext;
-- empty means "no token configured yet."
--
-- Decision NOT made here: how to surface this row in the JSON API.
-- Phase 7c adds GET/PUT handlers; the schema is intentionally
-- generous (every field nullable / empty-able) so the API can
-- accept partial updates without schema churn.

CREATE TABLE entry_bindings (
    entry_id                 TEXT NOT NULL PRIMARY KEY
                             REFERENCES factory_entries(id) ON DELETE CASCADE,
    target_id                TEXT REFERENCES factory_targets(id) ON DELETE SET NULL,
    client_id                TEXT NOT NULL DEFAULT '',
    site_pool_collector      TEXT NOT NULL DEFAULT '',
    site_pool_trust_domain   TEXT NOT NULL DEFAULT '',
    site_pool_token_envelope TEXT NOT NULL DEFAULT '',
    condor_tarball           TEXT NOT NULL DEFAULT '',
    condor_tarball_sha256    TEXT NOT NULL DEFAULT '',
    created_at               TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at               TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- Index for the resolver's hot path: ControlLoop.tickGroup calls
-- ResolveBinding(entryID) once per matched entry per Tick. The
-- PRIMARY KEY already covers this, but make the intent explicit
-- for future schema readers who'll wonder why there's no covering
-- index.
-- (No-op: SQLite auto-indexes the PK.)

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE entry_bindings;
-- +goose StatementEnd
