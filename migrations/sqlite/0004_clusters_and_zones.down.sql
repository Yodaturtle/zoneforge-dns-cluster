-- 0004_clusters_and_zones (down)

DROP TABLE IF EXISTS operation_steps;
DROP TABLE IF EXISTS operations;
DROP TABLE IF EXISTS zone_placements;
DROP TABLE IF EXISTS zones;
DROP TABLE IF EXISTS cluster_nodes;
DROP TABLE IF EXISTS clusters;
ALTER TABLE nodes DROP COLUMN transfer_address;
