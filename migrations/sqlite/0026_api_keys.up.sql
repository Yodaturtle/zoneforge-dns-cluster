-- 0026_api_keys
--
-- Generic API keys are independent from Zoneforge-to-Zoneforge credentials
-- and from the retired role-based integration tokens. Only a hash of the
-- presented secret is stored; scopes are explicit capabilities.

CREATE TABLE api_keys (
    id           TEXT NOT NULL PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL,
    prefix       TEXT NOT NULL,
    scopes_json  TEXT NOT NULL DEFAULT '[]',
    created_by   TEXT NOT NULL DEFAULT '',
    last_used_at TEXT,
    revoked_at   TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE UNIQUE INDEX api_keys_hash ON api_keys (token_hash);
CREATE INDEX api_keys_active ON api_keys (revoked_at, created_at);
