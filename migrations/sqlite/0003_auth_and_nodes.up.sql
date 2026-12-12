-- 0003_auth_and_nodes
--
-- Sessions, login history and the PowerDNS nodes Zoneforge talks to.

CREATE TABLE sessions (
    id            TEXT NOT NULL PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Only the hash of the cookie value is stored. A dump of this table must
    -- not hand anyone a usable session.
    token_hash    TEXT NOT NULL,
    -- Per-session CSRF token, handed to the client and required back in a
    -- header for every state-changing request.
    csrf_token    TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    client_ip     TEXT NOT NULL DEFAULT '',
    user_agent    TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX sessions_token_hash ON sessions (token_hash);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires_at ON sessions (expires_at);

CREATE TABLE login_events (
    id           TEXT NOT NULL PRIMARY KEY,
    occurred_at  TEXT NOT NULL,
    -- Kept even when no such user exists: failed attempts against unknown
    -- names are exactly what an attack looks like.
    username     TEXT NOT NULL DEFAULT '',
    user_id      TEXT NOT NULL DEFAULT '',
    result       TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    client_ip    TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX login_events_occurred_at ON login_events (occurred_at);
CREATE INDEX login_events_username ON login_events (username);

CREATE TABLE nodes (
    id                  TEXT NOT NULL PRIMARY KEY,
    name                TEXT NOT NULL,
    description         TEXT NOT NULL DEFAULT '',
    -- Base URL of the PowerDNS HTTP API, for example
    -- http://203.0.113.10:8081 - without the /api/v1 suffix.
    api_url             TEXT NOT NULL,
    -- PowerDNS calls the local instance "localhost" in its API paths. It is a
    -- field rather than a constant because the value is part of the URL and
    -- a proxy in front of several instances may use something else.
    server_id           TEXT NOT NULL DEFAULT 'localhost',
    -- Encrypted with the master key, never readable from the API.
    api_key_ciphertext  TEXT NOT NULL,
    verify_tls          INTEGER NOT NULL DEFAULT 1,
    -- Cosmetic, helps operators tell nodes apart in lists.
    color               TEXT NOT NULL DEFAULT '',
    -- Last known reachability. Derived data: authoritative truth is always
    -- the node itself, this is only what the last probe saw.
    status              TEXT NOT NULL DEFAULT 'unknown',
    status_message      TEXT NOT NULL DEFAULT '',
    pdns_version        TEXT NOT NULL DEFAULT '',
    last_checked_at     TEXT,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE UNIQUE INDEX nodes_name_unique ON nodes (LOWER(name));
