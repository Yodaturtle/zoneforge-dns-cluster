-- 0019_node_mode_and_cluster_tsig
--
-- Two model changes.
--
-- 1. A node is either standalone or a member of exactly one cluster.
--
--    The flag "cluster only" is dropped. It described an intent, not a state -
--    a node could count as standalone and sit in a cluster at the same time.
--    The state now follows from membership: a node listed in cluster_nodes is
--    a cluster node, otherwise standalone. Its role follows from whether it is
--    the primary of its cluster.
--
--    The column stays for now so that a rollback remains possible; it is no
--    longer read.
--
-- 2. TSIG belongs to the cluster, not to the individual zone.
--
--    For the administrator a key secures transfers within a cluster. That
--    PowerDNS binds it per zone through metadata is a technical detail
--    Zoneforge hides.

ALTER TABLE clusters ADD COLUMN tsig_key_id TEXT REFERENCES tsig_keys(id) ON DELETE SET NULL;

-- A cluster has exactly one primary, and it must be a member. Until now this
-- was only checked in the service.
CREATE INDEX idx_clusters_primary ON clusters(primary_node_id);
