-- 0025_record_templates
--
-- Reusable record values and record sets are instance-local configuration.
-- Remote instances expose their own templates read-only through federation;
-- they are never copied into these tables.

CREATE TABLE record_value_templates (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    record_type TEXT NOT NULL,
    value       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX record_value_templates_name_type
    ON record_value_templates (LOWER(name), record_type);
CREATE INDEX record_value_templates_type
    ON record_value_templates (record_type, LOWER(name));

CREATE TABLE record_set_templates (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    items_json  TEXT NOT NULL DEFAULT '[]',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX record_set_templates_name
    ON record_set_templates (LOWER(name));
