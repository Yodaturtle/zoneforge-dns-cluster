-- 0009_passkeys
--
-- WebAuthn credentials and the short-lived challenges that go with them.

CREATE TABLE webauthn_credentials (
    id            TEXT NOT NULL PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Base64 of the raw credential id, used to find the row on login.
    credential_id TEXT NOT NULL,
    -- The full credential as the library serialises it. Stored whole rather
    -- than split into columns: the library owns that structure, and a schema
    -- that mirrors it would have to be migrated on every library update.
    credential    TEXT NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    sign_count    INTEGER NOT NULL DEFAULT 0,
    -- A mismatch here means the authenticator may have been cloned.
    clone_warning INTEGER NOT NULL DEFAULT 0,
    last_used_at  TEXT,
    created_at    TEXT NOT NULL
);

CREATE UNIQUE INDEX webauthn_credentials_cred ON webauthn_credentials (credential_id);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials (user_id);

CREATE TABLE webauthn_sessions (
    id         TEXT NOT NULL PRIMARY KEY,
    -- Empty for a discoverable login, where the user is only known once the
    -- authenticator answers.
    user_id    TEXT NOT NULL DEFAULT '',
    purpose    TEXT NOT NULL,
    data       TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX webauthn_sessions_expires ON webauthn_sessions (expires_at);
