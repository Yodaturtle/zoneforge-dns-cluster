-- 0006_tsig_and_tokens
--
-- TSIG keys as Zoneforge knows them, and tokens for machine access.

CREATE TABLE tsig_keys (
    id           TEXT NOT NULL PRIMARY KEY,
    -- The name is what PowerDNS uses to refer to the key on every node.
    name         TEXT NOT NULL,
    algorithm    TEXT NOT NULL DEFAULT 'hmac-sha256',
    -- Encrypted with the master key. Needed because the same secret has to be
    -- installed on every node of a transfer relationship, and PowerDNS only
    -- hands it out at creation time.
    secret_ciphertext TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE UNIQUE INDEX tsig_keys_name_unique ON tsig_keys (LOWER(name));

-- Which nodes already carry the key, so the interface can show what is still
-- missing rather than assuming a rollout succeeded everywhere.
CREATE TABLE tsig_key_nodes (
    tsig_key_id TEXT NOT NULL REFERENCES tsig_keys(id) ON DELETE CASCADE,
    node_id     TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    installed_at TEXT NOT NULL,
    PRIMARY KEY (tsig_key_id, node_id)
);

CREATE TABLE integration_tokens (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    -- Only the hash is stored; the token is shown once at creation.
    token_hash  TEXT NOT NULL,
    -- Prefix is the visible part, so a token can be identified in a list
    -- without being able to reconstruct it.
    prefix      TEXT NOT NULL,
    role        TEXT NOT NULL DEFAULT 'viewer',
    created_by  TEXT NOT NULL DEFAULT '',
    expires_at  TEXT,
    last_used_at TEXT,
    revoked_at  TEXT,
    created_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX integration_tokens_hash ON integration_tokens (token_hash);
