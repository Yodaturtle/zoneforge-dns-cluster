-- 0014_certificates (down)

ALTER TABLE nodes DROP COLUMN ca_certificate;
DROP INDEX IF EXISTS idx_certificates_expiry;
DROP INDEX IF EXISTS idx_certificates_name;
DROP TABLE IF EXISTS certificates;
