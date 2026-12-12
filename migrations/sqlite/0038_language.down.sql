-- 0038_language (down)

DELETE FROM settings WHERE key = 'ui.language';
ALTER TABLE users DROP COLUMN language;
