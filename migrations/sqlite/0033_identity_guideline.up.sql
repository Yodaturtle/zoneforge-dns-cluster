-- 0033_identity_guideline
--
-- The sign-in through an identity provider is brought in line with one common
-- layout: saving is separate from switching on, the provider is one of three
-- profiles, accounts that lost their access are marked, and the addresses
-- registered at the provider get one fixed shape.
--
-- Nothing that was configured before stops working:
--
--   * A configuration that is switched on stays switched on.
--   * The addresses registered at the provider keep being used (legacy_paths)
--     until an administrator has registered the new ones.
--   * Rights that were given to provider accounts by hand stay
--     (keep_manual_rights), and accounts are linked by username if that was
--     the rule (link_policy keeps its value).

-- keycloak | entra | generic
ALTER TABLE sso_config ADD COLUMN provider_type TEXT NOT NULL DEFAULT 'keycloak';
UPDATE sso_config
   SET provider_type = CASE
         WHEN issuer LIKE '%/realms/%' THEN 'keycloak'
         WHEN issuer LIKE 'https://login.microsoftonline.com/%' THEN 'entra'
         WHEN issuer = '' THEN 'keycloak'
         ELSE 'generic' END;

-- redirect | button. Kept apart from "mode" so the choice survives switching
-- the sign-in off.
ALTER TABLE sso_config ADD COLUMN behavior TEXT NOT NULL DEFAULT 'button';
UPDATE sso_config SET behavior = 'redirect' WHERE mode = 'enforced';

ALTER TABLE sso_config ADD COLUMN auto_create            INTEGER NOT NULL DEFAULT 1;
ALTER TABLE sso_config ADD COLUMN orphan_auto_delete     INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sso_config ADD COLUMN orphan_days            INTEGER NOT NULL DEFAULT 30;
-- How often the directory is read on its own. 0 = only on request and at
-- sign-ins.
ALTER TABLE sso_config ADD COLUMN directory_sync_minutes INTEGER NOT NULL DEFAULT 60;
ALTER TABLE sso_config ADD COLUMN max_session_hours      INTEGER NOT NULL DEFAULT 12;
ALTER TABLE sso_config ADD COLUMN clock_skew_seconds     INTEGER NOT NULL DEFAULT 60;
ALTER TABLE sso_config ADD COLUMN username_claim         TEXT    NOT NULL DEFAULT 'preferred_username';
ALTER TABLE sso_config ADD COLUMN name_claim             TEXT    NOT NULL DEFAULT 'name';
ALTER TABLE sso_config ADD COLUMN email_claim            TEXT    NOT NULL DEFAULT 'email';
-- Day the client secret runs out at the provider, YYYY-MM-DD. Empty = none.
ALTER TABLE sso_config ADD COLUMN secret_expires_on      TEXT    NOT NULL DEFAULT '';

-- 1 = the addresses of earlier versions are the ones registered at the
-- provider and are sent to it.
ALTER TABLE sso_config ADD COLUMN legacy_paths       INTEGER NOT NULL DEFAULT 0;
UPDATE sso_config SET legacy_paths = 1 WHERE issuer <> '';
-- 1 = rights given by hand to provider accounts are left alone at sign-in.
ALTER TABLE sso_config ADD COLUMN keep_manual_rights INTEGER NOT NULL DEFAULT 0;
UPDATE sso_config SET keep_manual_rights = 1;

-- The last "check the connection", and for which connection data it was run.
ALTER TABLE sso_config ADD COLUMN checked_at             TEXT    NOT NULL DEFAULT '';
ALTER TABLE sso_config ADD COLUMN check_ok               INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sso_config ADD COLUMN check_fingerprint      TEXT    NOT NULL DEFAULT '';
ALTER TABLE sso_config ADD COLUMN check_result           TEXT    NOT NULL DEFAULT '';
ALTER TABLE sso_config ADD COLUMN login_tested_at        TEXT    NOT NULL DEFAULT '';
ALTER TABLE sso_config ADD COLUMN login_test_fingerprint TEXT    NOT NULL DEFAULT '';

-- Where an assignment came from (directory | manual), and for a client role
-- which client it belongs to.
ALTER TABLE group_external_links ADD COLUMN source    TEXT NOT NULL DEFAULT '';
ALTER TABLE group_external_links ADD COLUMN client_id TEXT NOT NULL DEFAULT '';
UPDATE group_external_links
   SET source = CASE WHEN external_id <> '' THEN 'directory' ELSE 'manual' END;
UPDATE group_external_links
   SET client_id = COALESCE((SELECT client_id FROM sso_config WHERE id = 'default'), '')
 WHERE kind = 'client_role';

-- A provider account without access: since when and why
-- (directory = gone at the provider, assignment = no assignment matched).
ALTER TABLE users ADD COLUMN access_lost_at     TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN access_lost_reason TEXT NOT NULL DEFAULT '';
-- Set for an account created ahead of the person's first sign-in.
ALTER TABLE users ADD COLUMN provisioned_at     TEXT NOT NULL DEFAULT '';

CREATE INDEX users_access_lost ON users (access_lost_at) WHERE access_lost_at <> '';

-- The outcome of a trial sign-in, kept for the administrator who started it.
-- No tokens are stored.
CREATE TABLE sso_login_tests (
    session_id TEXT NOT NULL PRIMARY KEY,
    result     TEXT NOT NULL,
    created_at TEXT NOT NULL
);

-- Logout tokens that were already acted on, so none is accepted twice.
CREATE TABLE sso_logout_tokens (
    jti        TEXT NOT NULL PRIMARY KEY,
    expires_at TEXT NOT NULL
);
