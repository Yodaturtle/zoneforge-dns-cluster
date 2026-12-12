-- 0032_identity_roles (down)
--
-- The older schema knows one group path per group and one group per path.
-- Assignments to roles, and every assignment beyond the first of a group or
-- of a path, cannot be represented and are dropped.

ALTER TABLE sso_config DROP COLUMN directory_enabled;
ALTER TABLE sso_config DROP COLUMN membership_sources;
ALTER TABLE sso_config DROP COLUMN client_roles_claim;
ALTER TABLE sso_config DROP COLUMN roles_claim;

CREATE TABLE sso_known_groups (
    path          TEXT NOT NULL PRIMARY KEY,
    first_seen_at TEXT NOT NULL,
    last_seen_at  TEXT NOT NULL
);

INSERT INTO sso_known_groups (path, first_seen_at, last_seen_at)
SELECT value, first_seen_at, last_seen_at FROM sso_known_values WHERE kind = 'group';

DROP TABLE IF EXISTS sso_known_values;

ALTER TABLE groups ADD COLUMN external_path             TEXT    NOT NULL DEFAULT '';
ALTER TABLE groups ADD COLUMN external_include_children INTEGER NOT NULL DEFAULT 0;

UPDATE groups
   SET external_path = l.value, external_include_children = l.include_children
  FROM (SELECT group_id, value, include_children
          FROM group_external_links
         WHERE kind = 'group'
           AND id IN (SELECT MIN(id) FROM group_external_links
                       WHERE kind = 'group' GROUP BY LOWER(value))
           AND id IN (SELECT MIN(id) FROM group_external_links
                       WHERE kind = 'group' GROUP BY group_id)) AS l
 WHERE groups.id = l.group_id;

CREATE UNIQUE INDEX groups_external_path_unique
    ON groups (LOWER(external_path)) WHERE external_path <> '';

DROP INDEX IF EXISTS group_external_links_kind;
DROP INDEX IF EXISTS group_external_links_unique;
DROP TABLE IF EXISTS group_external_links;
