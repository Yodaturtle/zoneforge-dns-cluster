-- 0032_identity_roles
--
-- Roles of the identity provider next to its groups, and more than one
-- assignment per group.
--
-- Until now a group could follow exactly one group path of the provider. A
-- provider that hands out rights through roles could not be mapped at all, and
-- a group that should follow two paths needed a twin.
--
-- A group now has any number of assignments. Each one names either a group
-- path, a role, or a role of this instance's own client. A person belongs to
-- the group as soon as one assignment matches.
--
--   * external_id is the provider's own identifier of the group or role. It is
--     only known when the value was picked from the provider's directory. With
--     it an assignment follows a rename or a move at the provider; without it
--     the value is compared as written.
--   * missing marks an assignment whose identifier the provider no longer
--     knows. Nothing is deleted on the provider's word: the administrator sees
--     the mark and decides.

CREATE TABLE group_external_links (
    id               TEXT    NOT NULL PRIMARY KEY,
    group_id         TEXT    NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    -- group | role | client_role
    kind             TEXT    NOT NULL,
    -- A group path with a leading slash, or a role name.
    value            TEXT    NOT NULL,
    -- Group paths only: members of groups below the path count as well.
    include_children INTEGER NOT NULL DEFAULT 0,
    external_id      TEXT    NOT NULL DEFAULT '',
    missing          INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);

CREATE UNIQUE INDEX group_external_links_unique
    ON group_external_links (group_id, kind, value);
CREATE INDEX group_external_links_kind
    ON group_external_links (kind);

-- The existing assignments move over unchanged. One group had at most one, so
-- the group's own identifier serves as the identifier of its assignment.
INSERT INTO group_external_links
    (id, group_id, kind, value, include_children, external_id, missing, created_at, updated_at)
SELECT id, id, 'group', external_path, external_include_children, '', 0, updated_at, updated_at
  FROM groups
 WHERE external_path <> '';

DROP INDEX IF EXISTS groups_external_path_unique;
ALTER TABLE groups DROP COLUMN external_include_children;
ALTER TABLE groups DROP COLUMN external_path;

-- What the provider has reported at sign-ins, now for roles as well. Still
-- purely a convenience for the interface when the directory cannot be read.
CREATE TABLE sso_known_values (
    kind          TEXT NOT NULL,
    value         TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL,
    PRIMARY KEY (kind, value)
);

INSERT INTO sso_known_values (kind, value, first_seen_at, last_seen_at)
SELECT 'group', path, first_seen_at, last_seen_at FROM sso_known_groups;

DROP TABLE sso_known_groups;

-- Where the roles are found in what the provider reports. The defaults are
-- the places Keycloak uses; {client} stands for the client id of this
-- instance.
ALTER TABLE sso_config ADD COLUMN roles_claim        TEXT NOT NULL DEFAULT 'realm_access.roles';
ALTER TABLE sso_config ADD COLUMN client_roles_claim TEXT NOT NULL DEFAULT 'resource_access.{client}.roles';
-- groups_and_roles | groups | roles: which assignments count at all. Lets an
-- instance move from groups to roles without deleting the old assignments
-- first.
ALTER TABLE sso_config ADD COLUMN membership_sources TEXT NOT NULL DEFAULT 'groups_and_roles';
-- Read the groups and roles of the provider through its administration
-- interface, with the client's own service account. Read only.
ALTER TABLE sso_config ADD COLUMN directory_enabled  INTEGER NOT NULL DEFAULT 0;
