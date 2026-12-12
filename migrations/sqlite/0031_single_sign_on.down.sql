-- 0031_single_sign_on (down)
--
-- Accounts that were created by the identity provider have no local password.
-- They stay in the table but cannot sign in until an administrator sets one.

DROP INDEX IF EXISTS sessions_sso_sid;
ALTER TABLE sessions DROP COLUMN sso_checked_at;
ALTER TABLE sessions DROP COLUMN sso_tokens_ciphertext;
ALTER TABLE sessions DROP COLUMN sso_sid;
ALTER TABLE sessions DROP COLUMN auth_method;

DROP INDEX IF EXISTS groups_external_path_unique;
ALTER TABLE groups DROP COLUMN external_include_children;
ALTER TABLE groups DROP COLUMN external_path;

DROP INDEX IF EXISTS users_external_identity;
ALTER TABLE users DROP COLUMN external_synced_at;
ALTER TABLE users DROP COLUMN external_subject;
ALTER TABLE users DROP COLUMN external_issuer;
ALTER TABLE users DROP COLUMN auth_source;

DROP TABLE IF EXISTS sso_known_groups;
DROP TABLE IF EXISTS sso_login_states;
DROP TABLE IF EXISTS sso_config;
