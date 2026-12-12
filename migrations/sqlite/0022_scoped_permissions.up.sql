-- 0022_scoped_permissions
--
-- Human users and groups no longer use the viewer/operator/admin role presets.
-- Instance administration and DNS-zone scope are independent decisions.

ALTER TABLE users ADD COLUMN system_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN global_zone_access INTEGER NOT NULL DEFAULT 0;

ALTER TABLE groups ADD COLUMN system_admin INTEGER NOT NULL DEFAULT 0;
ALTER TABLE groups ADD COLUMN global_zone_access INTEGER NOT NULL DEFAULT 0;

-- Preserve the meaningful capabilities of the old model without widening a
-- read-only viewer into a DNS editor.
UPDATE users
   SET system_admin = 1, global_zone_access = 1
 WHERE is_global_admin = 1 OR role = 'admin';
UPDATE users
   SET global_zone_access = 1
 WHERE role = 'operator';

UPDATE groups
   SET system_admin = 1, global_zone_access = 1
 WHERE role = 'admin';
UPDATE groups
   SET global_zone_access = 1
 WHERE role = 'operator';

-- A zone assignment now has one meaning: manage this zone. Old explicit read
-- assignments remain explicit assignments, but there is no read-only tier in
-- the new UI or authorisation model.
UPDATE zone_acl SET access = 'manage' WHERE access IN ('read', 'write');

-- Local restrictions for remote zones need the same user-or-group model as
-- local zones. Keep the old table for downgrade compatibility; new code uses
-- this generic ACL table.
CREATE TABLE remote_zone_acl (
    id             TEXT NOT NULL PRIMARY KEY,
    connection_id  TEXT NOT NULL REFERENCES federation_connections(id) ON DELETE CASCADE,
    remote_zone_id TEXT NOT NULL,
    remote_ref     TEXT NOT NULL DEFAULT '',
    subject_type   TEXT NOT NULL,
    subject_id     TEXT NOT NULL,
    access         TEXT NOT NULL DEFAULT 'manage',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE UNIQUE INDEX remote_zone_acl_unique
    ON remote_zone_acl (connection_id, remote_zone_id, subject_type, subject_id);
CREATE INDEX remote_zone_acl_subject
    ON remote_zone_acl (subject_type, subject_id);

INSERT INTO remote_zone_acl
    (id, connection_id, remote_zone_id, remote_ref, subject_type, subject_id, access, created_at, updated_at)
SELECT connection_id || ':' || user_id || ':' || remote_zone_id,
       connection_id, remote_zone_id, '', 'user', user_id, 'manage', created_at, updated_at
  FROM remote_local_access;
