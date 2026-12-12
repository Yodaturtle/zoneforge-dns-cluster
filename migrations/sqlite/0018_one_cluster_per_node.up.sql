-- 0018_one_cluster_per_node
--
-- A node belongs to at most one cluster.
--
-- Until now the primary key (cluster_id, node_id) allowed the same node in
-- any number of clusters. That makes no sense: a cluster says "these nodes
-- carry the same zones", and two clusters sharing a node turn that statement
-- into a guess. Which cluster defines the primary then? Which zones does the
-- node get during automatic provisioning?
--
-- Existing multiple assignments are reduced to the oldest one: it is the one
-- under which the zones were actually created.

DELETE FROM cluster_nodes
 WHERE rowid NOT IN (
   SELECT MIN(rowid) FROM cluster_nodes GROUP BY node_id
 );

CREATE UNIQUE INDEX idx_cluster_nodes_one_per_node ON cluster_nodes(node_id);
