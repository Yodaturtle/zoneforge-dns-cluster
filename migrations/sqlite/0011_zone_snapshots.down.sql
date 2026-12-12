-- 0011_zone_snapshots (down)

DROP TABLE IF EXISTS zone_snapshots;
ALTER TABLE zones DROP COLUMN missing_since;
