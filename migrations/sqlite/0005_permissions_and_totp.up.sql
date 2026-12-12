-- 0005_permissions_and_totp
--
-- Roles, groups, per-zone access and the second factor.
--
-- The role is a preset, not a hard-coded branch in the code: it expands into a
-- set of named permissions. That way a new capability means adding one
-- permission, not hunting down every "if is_admin" in the codebase.

ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer';
ALTER TABLE users ADD COLUMN totp_secret_ciphertext TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_confirmed_at TEXT;

-- Existing administrators keep their level.
UPDATE users SET role = 'admin' WHERE is_global_admin = 1;

CREATE TABLE recovery_codes (
    id         TEXT NOT NULL PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- Only the hash is stored. A code is shown exactly once, when it is
    -- generated; a database dump must not yield usable codes.
    code_hash  TEXT NOT NULL,
    used_at    TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX recovery_codes_user ON recovery_codes (user_id);

CREATE TABLE groups (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    role        TEXT NOT NULL DEFAULT 'viewer',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX groups_name_unique ON groups (LOWER(name));

CREATE TABLE group_members (
    group_id  TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_at  TEXT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX group_members_user ON group_members (user_id);

CREATE TABLE zone_acl (
    id           TEXT NOT NULL PRIMARY KEY,
    zone_id      TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    -- user or group. Kept generic so a permission can be granted to either
    -- without a second table.
    subject_type TEXT NOT NULL,
    subject_id   TEXT NOT NULL,
    -- read or write. Write implies read.
    access       TEXT NOT NULL,
    created_at   TEXT NOT NULL
);

CREATE UNIQUE INDEX zone_acl_unique ON zone_acl (zone_id, subject_type, subject_id);
CREATE INDEX zone_acl_subject ON zone_acl (subject_type, subject_id);
