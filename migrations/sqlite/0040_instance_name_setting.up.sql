-- 0040_instance_name_setting
--
-- The name chosen in the setup wizard is also the value of the setting
-- instance.name, so the settings page and notifications show the same name
-- as the sidebar. Installations that never saved the setting get the name of
-- their instance row.

INSERT INTO settings (key, value, updated_at, updated_by)
SELECT 'instance.name', name, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), ''
  FROM instance
 WHERE id = 'default'
   AND name <> ''
   AND NOT EXISTS (SELECT 1 FROM settings WHERE key = 'instance.name');
