-- 0002_drop_bootstrap_column (down)

ALTER TABLE instance ADD COLUMN bootstrap_consumed_at TEXT;
