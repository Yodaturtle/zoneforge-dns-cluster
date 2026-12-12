-- 0008_settings
--
-- Instance-wide settings an administrator changes through the interface.
-- Deliberately key/value: these are operational knobs, not a data model, and a
-- new knob should not need a migration.

CREATE TABLE settings (
    key        TEXT NOT NULL PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT ''
);
