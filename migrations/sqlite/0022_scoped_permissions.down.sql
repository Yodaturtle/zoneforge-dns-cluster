-- 0022_scoped_permissions (down)
DROP TABLE IF EXISTS remote_zone_acl;
UPDATE zone_acl SET access = 'write' WHERE access = 'manage';
ALTER TABLE groups DROP COLUMN global_zone_access;
ALTER TABLE groups DROP COLUMN system_admin;
ALTER TABLE users DROP COLUMN global_zone_access;
ALTER TABLE users DROP COLUMN system_admin;
