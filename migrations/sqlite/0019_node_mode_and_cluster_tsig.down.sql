-- 0019_node_mode_and_cluster_tsig (down)

DROP INDEX IF EXISTS idx_clusters_primary;
ALTER TABLE clusters DROP COLUMN tsig_key_id;
