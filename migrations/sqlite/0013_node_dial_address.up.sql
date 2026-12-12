-- 0013_node_dial_address
--
-- A fixed address under which a node is reached, regardless of what DNS
-- says.
--
-- The API of a secondary runs behind a proxy that routes the request by host
-- name. The host name would have to resolve for that - and if it lives in a
-- zone Zoneforge manages itself, a dependency loop appears: when the name
-- server fails, it can no longer be managed exactly when it needs repair.
--
-- With this address Zoneforge connects directly and still sends the host
-- name, so proxy and certificate keep matching.

ALTER TABLE nodes ADD COLUMN dial_address TEXT NOT NULL DEFAULT '';
