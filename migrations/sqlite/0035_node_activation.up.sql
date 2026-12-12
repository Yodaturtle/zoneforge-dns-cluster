-- 0035_node_activation
--
-- Saving a node is separate from switching it on. A node that is not active
-- is kept with its settings, but Zoneforge does not talk to it. Every node
-- that exists already was in use and stays active.

ALTER TABLE nodes ADD COLUMN active INTEGER NOT NULL DEFAULT 1;
