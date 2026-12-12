-- 0011_zone_snapshots
--
-- Two things: the time from which a zone is missing on its primary, and
-- stored zone contents.
--
-- Snapshots are the reason "restore" can work at all after a cluster was
-- rebuilt from scratch. Otherwise Zoneforge only keeps the intent - name,
-- primary, secondaries - but no records. Without a snapshot the structure can
-- be restored and nothing else.

ALTER TABLE zones ADD COLUMN missing_since TEXT;

CREATE TABLE zone_snapshots (
    id          TEXT NOT NULL PRIMARY KEY,
    zone_id     TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    -- The name is stored as well, so a snapshot stays readable even when the
    -- zone no longer exists in Zoneforge.
    zone_name   TEXT NOT NULL,
    serial      INTEGER NOT NULL DEFAULT 0,
    rrset_count INTEGER NOT NULL DEFAULT 0,
    -- Zone file in the same form as the export. Deliberately text and not a
    -- format of its own: what is stored here is usable without Zoneforge.
    content     TEXT NOT NULL,
    source_node TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);

CREATE INDEX zone_snapshots_zone ON zone_snapshots (zone_id, created_at);
CREATE INDEX zone_snapshots_created ON zone_snapshots (created_at);
