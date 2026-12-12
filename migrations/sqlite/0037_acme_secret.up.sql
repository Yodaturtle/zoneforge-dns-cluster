-- 0037_acme_secret
--
-- Keeps the password of an ACME access encrypted with the master key, so an
-- administrator can show it again later. The hash in secret_hash stays the
-- value sign-ins are checked against. Accesses created before this migration
-- have no stored password until it is renewed.

ALTER TABLE acme_access ADD COLUMN secret_enc TEXT NOT NULL DEFAULT '';
