-- 0012_cluster_defaults
--
-- A cluster now defines which node holds the writable copy and which name
-- servers the zones get.
--
-- Until now a cluster was only a set of nodes, so every zone had to ask
-- again who becomes primary and what the name servers are called - questions
-- whose answer is practically always the same for all zones of a cluster.
-- Repeated questions with the same answer are not flexibility but a source
-- of errors.

ALTER TABLE clusters ADD COLUMN primary_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL;

-- One line per name server, separated by line breaks. Suggested when a zone
-- is created and may differ per zone.
ALTER TABLE clusters ADD COLUMN default_nameservers TEXT NOT NULL DEFAULT '';
