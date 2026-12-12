-- 0016_placement_last_check
--
-- The time a secondary last queried its primary successfully.
--
-- PowerDNS reports this on the zone object as "last_check". A value of 0 means
-- the secondary never queried successfully - exactly the state in which
-- Zoneforge used to report "transfer running" although nothing had happened
-- for hours. The field was in the response all along; it was just not read.

ALTER TABLE zone_placements ADD COLUMN observed_last_check INTEGER NOT NULL DEFAULT 0;
