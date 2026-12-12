-- 0030_auth_hardening
--
-- Two gaps found in the 0.63.3 audit.
--
-- 1. A TOTP code stayed valid for its whole time window, so a code that had
--    been observed once could be presented a second time. The last accepted
--    time step is remembered per account; an equal or older step is refused.
--
-- 2. A discoverable passkey login used one shared challenge for the whole
--    instance. Every new login attempt replaced the challenge of everybody
--    else, so two people could not sign in at the same time and anyone could
--    keep the passkey login unusable by calling the public "begin" endpoint.
--    The challenge is now bound to the browser that asked for it; only the
--    hash of the binding value is stored.

ALTER TABLE users ADD COLUMN totp_last_counter INTEGER NOT NULL DEFAULT 0;

ALTER TABLE webauthn_sessions ADD COLUMN binding_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX webauthn_sessions_binding ON webauthn_sessions (binding_hash);

-- Challenges are short-lived; pending ones from before this change cannot be
-- matched to a browser any more.
DELETE FROM webauthn_sessions;
