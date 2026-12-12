-- 0014_certificates
--
-- Certificates are now kept.
--
-- A certificate that is shown only once is useless in operation: one wants to
-- know which exist, when they expire, and to download the files again when
-- the proxy is rebuilt.
--
-- The private key is stored encrypted, with the same method as the API keys
-- of the nodes. That raises no new question of trust: Zoneforge holds the
-- keys that control all name servers anyway.

CREATE TABLE certificates (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    subject         TEXT NOT NULL,
    -- Names and IP addresses it is valid for, separated by line breaks.
    names           TEXT NOT NULL DEFAULT '',
    fingerprint     TEXT NOT NULL,
    not_before      TEXT NOT NULL,
    not_after       TEXT NOT NULL,
    certificate_pem TEXT NOT NULL,
    key_ciphertext  TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    created_by      TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX idx_certificates_name ON certificates(LOWER(name));
CREATE INDEX idx_certificates_expiry ON certificates(not_after);

-- The certificate Zoneforge trusts for this node.
--
-- Previously the only option was to switch verification off entirely. That is
-- the worse solution: without verification the client accepts any
-- certificate, including that of a third party in between. With the stored
-- certificate it accepts exactly one.
ALTER TABLE nodes ADD COLUMN ca_certificate TEXT NOT NULL DEFAULT '';
