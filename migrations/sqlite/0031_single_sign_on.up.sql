-- 0031_single_sign_on
--
-- Sign-in through an external OpenID Connect identity provider, next to the
-- local accounts.
--
-- Three decisions shape this schema:
--
--   * Rights are not a second model. A group can be tied to a group path of
--     the identity provider; membership in such a group then follows the
--     provider, and the group's rights are assigned exactly like those of any
--     other group. Only what is actually mapped has to exist here.
--   * Local accounts stay first-class. An account is either local or managed
--     by the provider; local accounts keep working when the provider is down.
--   * A provider session is not trusted forever. The session row keeps what is
--     needed to ask the provider again and to end the session when it says so.

CREATE TABLE sso_config (
    id                       TEXT    NOT NULL PRIMARY KEY,
    -- disabled: local accounts only.
    -- optional: the login page offers both the local form and the provider.
    -- enforced: the login page forwards to the provider; the local form is
    --           only reachable through the local link.
    mode                     TEXT    NOT NULL DEFAULT 'disabled',
    -- How the provider is called in the interface, e.g. on the button and in
    -- the note on fields the provider owns.
    provider_name            TEXT    NOT NULL DEFAULT '',
    button_label             TEXT    NOT NULL DEFAULT '',
    issuer                   TEXT    NOT NULL DEFAULT '',
    client_id                TEXT    NOT NULL DEFAULT '',
    client_secret_ciphertext TEXT    NOT NULL DEFAULT '',
    scopes                   TEXT    NOT NULL DEFAULT 'openid profile email',
    groups_claim             TEXT    NOT NULL DEFAULT 'groups',
    -- Only group paths below this stem are looked at. Empty means all.
    groups_base              TEXT    NOT NULL DEFAULT '',
    -- any_account:   every account of the provider may sign in.
    -- mapped_groups: only members of a group that is tied to a local group.
    access_policy            TEXT    NOT NULL DEFAULT 'mapped_groups',
    -- How a first sign-in finds an existing local account:
    -- none | username | email | username_or_email
    link_policy              TEXT    NOT NULL DEFAULT 'username_or_email',
    -- Whether an account managed by the provider may still use its local
    -- password or passkey to sign in.
    local_login_linked       INTEGER NOT NULL DEFAULT 0,
    -- How often a running session is checked against the provider. 0 = never.
    recheck_minutes          INTEGER NOT NULL DEFAULT 15,
    -- Whether signing out here also ends the provider session.
    provider_logout          INTEGER NOT NULL DEFAULT 1,
    updated_at               TEXT    NOT NULL,
    updated_by               TEXT    NOT NULL DEFAULT '',
    CONSTRAINT sso_config_single_row CHECK (id = 'default')
);

-- One row per sign-in that has been started and not yet finished. The state
-- value itself is never stored, only its hash; the row is bound to the browser
-- through a second value that only travels in a cookie.
CREATE TABLE sso_login_states (
    state_hash    TEXT NOT NULL PRIMARY KEY,
    binding_hash  TEXT NOT NULL,
    nonce         TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    -- login | step_up
    purpose       TEXT NOT NULL,
    -- For step_up: the session that asked for the confirmation.
    session_id    TEXT NOT NULL DEFAULT '',
    return_to     TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL
);

CREATE INDEX sso_login_states_expires ON sso_login_states (expires_at);

-- Group paths the provider has reported so far. Purely a convenience for the
-- interface: an administrator picks from what exists instead of typing a path.
CREATE TABLE sso_known_groups (
    path          TEXT NOT NULL PRIMARY KEY,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL
);

ALTER TABLE users ADD COLUMN auth_source        TEXT NOT NULL DEFAULT 'local';
ALTER TABLE users ADD COLUMN external_issuer    TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN external_subject   TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN external_synced_at TEXT NOT NULL DEFAULT '';

CREATE UNIQUE INDEX users_external_identity
    ON users (external_issuer, external_subject) WHERE external_subject <> '';

ALTER TABLE groups ADD COLUMN external_path             TEXT    NOT NULL DEFAULT '';
ALTER TABLE groups ADD COLUMN external_include_children INTEGER NOT NULL DEFAULT 0;

CREATE UNIQUE INDEX groups_external_path_unique
    ON groups (LOWER(external_path)) WHERE external_path <> '';

-- password | passkey | sso
ALTER TABLE sessions ADD COLUMN auth_method           TEXT NOT NULL DEFAULT 'password';
ALTER TABLE sessions ADD COLUMN sso_sid               TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN sso_tokens_ciphertext TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN sso_checked_at        TEXT NOT NULL DEFAULT '';

CREATE INDEX sessions_sso_sid ON sessions (sso_sid) WHERE sso_sid <> '';
