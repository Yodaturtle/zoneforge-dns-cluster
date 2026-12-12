-- 0038_language
--
-- The interface exists in more than one language. An account can choose its
-- own; an empty value follows the language of the installation.
--
-- The language of the installation is the setting ui.language. Installations
-- that already have accounts were German before this migration and stay
-- German; a new installation chooses its language during setup.

ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT '';

INSERT INTO settings (key, value, updated_at, updated_by)
SELECT 'ui.language', 'de', strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ''
 WHERE EXISTS (SELECT 1 FROM users)
   AND NOT EXISTS (SELECT 1 FROM settings WHERE key = 'ui.language');
