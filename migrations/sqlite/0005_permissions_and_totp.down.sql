-- 0005_permissions_and_totp (down)

DROP TABLE IF EXISTS zone_acl;
DROP TABLE IF EXISTS group_members;
DROP TABLE IF EXISTS groups;
DROP TABLE IF EXISTS recovery_codes;
ALTER TABLE users DROP COLUMN totp_confirmed_at;
ALTER TABLE users DROP COLUMN totp_secret_ciphertext;
ALTER TABLE users DROP COLUMN role;
