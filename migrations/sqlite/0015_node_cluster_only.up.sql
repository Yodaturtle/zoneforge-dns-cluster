-- 0015_node_cluster_only
--
-- A node that is used only as part of a cluster.
--
-- Otherwise all nodes are offered when a standalone zone is created,
-- including those meant only as cluster members. That invites a placement
-- nobody intended - and that then sits outside any cluster logic.
--
-- The flag only restricts standalone use. Within a cluster such a node may do
-- everything, including being primary.

ALTER TABLE nodes ADD COLUMN cluster_only INTEGER NOT NULL DEFAULT 0;
