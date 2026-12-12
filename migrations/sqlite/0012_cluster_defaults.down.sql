-- 0012_cluster_defaults (down)

ALTER TABLE clusters DROP COLUMN default_nameservers;
ALTER TABLE clusters DROP COLUMN primary_node_id;
