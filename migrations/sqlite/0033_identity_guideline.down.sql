-- 0033_identity_guideline (down)
--
-- The older schema has no profiles, no marks on accounts and no trial
-- sign-in. What was configured before 0033 is untouched by this.

DROP TABLE IF EXISTS sso_logout_tokens;
DROP TABLE IF EXISTS sso_login_tests;

DROP INDEX IF EXISTS users_access_lost;
ALTER TABLE users DROP COLUMN provisioned_at;
ALTER TABLE users DROP COLUMN access_lost_reason;
ALTER TABLE users DROP COLUMN access_lost_at;

ALTER TABLE group_external_links DROP COLUMN client_id;
ALTER TABLE group_external_links DROP COLUMN source;

ALTER TABLE sso_config DROP COLUMN login_test_fingerprint;
ALTER TABLE sso_config DROP COLUMN login_tested_at;
ALTER TABLE sso_config DROP COLUMN check_result;
ALTER TABLE sso_config DROP COLUMN check_fingerprint;
ALTER TABLE sso_config DROP COLUMN check_ok;
ALTER TABLE sso_config DROP COLUMN checked_at;
ALTER TABLE sso_config DROP COLUMN keep_manual_rights;
ALTER TABLE sso_config DROP COLUMN legacy_paths;
ALTER TABLE sso_config DROP COLUMN secret_expires_on;
ALTER TABLE sso_config DROP COLUMN email_claim;
ALTER TABLE sso_config DROP COLUMN name_claim;
ALTER TABLE sso_config DROP COLUMN username_claim;
ALTER TABLE sso_config DROP COLUMN clock_skew_seconds;
ALTER TABLE sso_config DROP COLUMN max_session_hours;
ALTER TABLE sso_config DROP COLUMN directory_sync_minutes;
ALTER TABLE sso_config DROP COLUMN orphan_days;
ALTER TABLE sso_config DROP COLUMN orphan_auto_delete;
ALTER TABLE sso_config DROP COLUMN auto_create;
ALTER TABLE sso_config DROP COLUMN behavior;
ALTER TABLE sso_config DROP COLUMN provider_type;
