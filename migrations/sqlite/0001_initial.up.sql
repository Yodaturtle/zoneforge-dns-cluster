-- 0001_initial
--
-- The three tables Zoneforge cannot operate without: the instance row that
-- records whether the first-run setup is done, the users who may act, and the
-- audit trail that records what they did.
--
-- Conventions used throughout the schema:
--   * identifiers are ULID strings, never auto-increment values
--   * timestamps are UTC text in RFC3339 with milliseconds
--   * column and table names are English
--   * no SQLite-specific types, so the same DDL ports with minimal edits

CREATE TABLE instance (
    -- Single row, fixed id. A check constraint is cheaper than application
    -- logic that has to defend against a second instance row appearing.
    id                    TEXT    NOT NULL PRIMARY KEY,
    name                  TEXT    NOT NULL,
    public_url            TEXT    NOT NULL DEFAULT '',
    setup_completed_at    TEXT,
    bootstrap_consumed_at TEXT,
    schema_owner          TEXT    NOT NULL DEFAULT 'zoneforge',
    created_at            TEXT    NOT NULL,
    updated_at            TEXT    NOT NULL,
    CONSTRAINT instance_single_row CHECK (id = 'default')
);

CREATE TABLE users (
    id               TEXT    NOT NULL PRIMARY KEY,
    username         TEXT    NOT NULL,
    display_name     TEXT    NOT NULL DEFAULT '',
    email            TEXT    NOT NULL DEFAULT '',
    -- Empty when the account authenticates by passkey only. The algorithm
    -- parameters live inside the hash string, so they can be raised later
    -- without a schema change.
    password_hash    TEXT    NOT NULL DEFAULT '',
    is_global_admin  INTEGER NOT NULL DEFAULT 0,
    disabled_at      TEXT,
    last_login_at    TEXT,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);

-- Usernames are compared case-insensitively; storing them folded would lose
-- the spelling the user chose, so the index does the folding instead.
CREATE UNIQUE INDEX users_username_unique ON users (LOWER(username));

CREATE TABLE audit_events (
    id             TEXT NOT NULL PRIMARY KEY,
    occurred_at    TEXT NOT NULL,
    -- Kept as plain columns rather than a foreign key to users: an audit
    -- entry must survive the deletion of the account that caused it.
    actor_user_id  TEXT NOT NULL DEFAULT '',
    actor_name     TEXT NOT NULL DEFAULT '',
    actor_type     TEXT NOT NULL DEFAULT 'user',
    action         TEXT NOT NULL,
    object_type    TEXT NOT NULL DEFAULT '',
    object_id      TEXT NOT NULL DEFAULT '',
    object_label   TEXT NOT NULL DEFAULT '',
    result         TEXT NOT NULL DEFAULT 'success',
    request_id     TEXT NOT NULL DEFAULT '',
    client_ip      TEXT NOT NULL DEFAULT '',
    -- Before and after state as JSON, for the diff view. Never contains
    -- secret values; those are redacted before the event is written.
    before_json    TEXT NOT NULL DEFAULT '',
    after_json     TEXT NOT NULL DEFAULT '',
    message        TEXT NOT NULL DEFAULT ''
);

CREATE INDEX audit_events_occurred_at ON audit_events (occurred_at);
CREATE INDEX audit_events_object ON audit_events (object_type, object_id);
CREATE INDEX audit_events_actor ON audit_events (actor_user_id);
