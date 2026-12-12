-- 0039_neutral_defaults
--
-- Maintenance windows are evaluated in UTC unless a time zone is set. Until
-- now the default was Europe/Berlin. Installations that already have
-- accounts and never stored a time zone keep the one their windows have been
-- evaluated in.

INSERT INTO settings (key, value, updated_at, updated_by)
SELECT 'maintenance.timezone', 'Europe/Berlin', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ''
 WHERE EXISTS (SELECT 1 FROM users)
   AND NOT EXISTS (SELECT 1 FROM settings WHERE key = 'maintenance.timezone');
