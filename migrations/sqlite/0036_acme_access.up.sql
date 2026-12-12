-- 0036_acme_access
--
-- Credentials for certificate clients that answer DNS-01 challenges through
-- the httpreq interface. Each access may only add and remove TXT values at
-- _acme-challenge names inside the zones listed in zones_json. Only a hash of
-- the password is stored.

CREATE TABLE acme_access (
    id           TEXT NOT NULL PRIMARY KEY,
    name         TEXT NOT NULL,
    username     TEXT NOT NULL,
    secret_hash  TEXT NOT NULL,
    zones_json   TEXT NOT NULL DEFAULT '[]',
    created_by   TEXT NOT NULL DEFAULT '',
    last_used_at TEXT,
    revoked_at   TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE UNIQUE INDEX acme_access_username ON acme_access (username);
CREATE INDEX acme_access_active ON acme_access (revoked_at, created_at);
