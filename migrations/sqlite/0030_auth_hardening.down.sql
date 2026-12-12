-- 0030_auth_hardening (down)

DROP INDEX IF EXISTS webauthn_sessions_binding;
ALTER TABLE webauthn_sessions DROP COLUMN binding_hash;
ALTER TABLE users DROP COLUMN totp_last_counter;
