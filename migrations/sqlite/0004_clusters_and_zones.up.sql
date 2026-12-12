-- 0004_clusters_and_zones
--
-- Node, cluster and zone are separate objects on purpose. A node is a server,
-- a cluster is a group of servers, and a zone decides per instance which node
-- carries it in which role. A global "this node is a secondary" flag was one
-- of the mistakes of the predecessor: the same server is routinely primary for
-- one zone and secondary for another.

-- The address other name servers use to reach this node for AXFR and NOTIFY.
-- Not the same as the API URL: the API lives on a management network, zone
-- transfer happens between the servers themselves.
ALTER TABLE nodes ADD COLUMN transfer_address TEXT NOT NULL DEFAULT '';

CREATE TABLE clusters (
    id          TEXT NOT NULL PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    color       TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX clusters_name_unique ON clusters (LOWER(name));

CREATE TABLE cluster_nodes (
    cluster_id TEXT NOT NULL REFERENCES clusters(id) ON DELETE CASCADE,
    node_id    TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    added_at   TEXT NOT NULL,
    PRIMARY KEY (cluster_id, node_id)
);

CREATE INDEX cluster_nodes_node ON cluster_nodes (node_id);

CREATE TABLE zones (
    id              TEXT NOT NULL PRIMARY KEY,
    -- Canonical absolute name, lower case with a trailing dot. Comparisons
    -- against what a node reports only work if both sides agree on the form.
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    -- Empty for a zone that lives on a single node without a cluster.
    cluster_id      TEXT REFERENCES clusters(id) ON DELETE SET NULL,
    -- managed:  Zoneforge orchestrates this zone
    -- observed: Zoneforge watches it but changes nothing by itself
    management_mode TEXT NOT NULL DEFAULT 'managed',
    dnssec_state    TEXT NOT NULL DEFAULT 'unsigned',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE UNIQUE INDEX zones_name_unique ON zones (LOWER(name));
CREATE INDEX zones_cluster ON zones (cluster_id);

CREATE TABLE zone_placements (
    id          TEXT NOT NULL PRIMARY KEY,
    zone_id     TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    node_id     TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    -- primary or secondary. Per zone and node, never globally per node.
    role        TEXT NOT NULL,
    -- What Zoneforge intends. The observed columns hold what was last seen on
    -- the node itself; the difference between the two is the whole point.
    desired     INTEGER NOT NULL DEFAULT 1,
    observed_state   TEXT NOT NULL DEFAULT 'unknown',
    observed_serial  INTEGER NOT NULL DEFAULT 0,
    observed_role    TEXT NOT NULL DEFAULT '',
    last_observed_at TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE UNIQUE INDEX zone_placements_unique ON zone_placements (zone_id, node_id);
CREATE INDEX zone_placements_node ON zone_placements (node_id);

CREATE TABLE operations (
    id            TEXT NOT NULL PRIMARY KEY,
    type          TEXT NOT NULL,
    status        TEXT NOT NULL,
    object_type   TEXT NOT NULL DEFAULT '',
    object_id     TEXT NOT NULL DEFAULT '',
    object_label  TEXT NOT NULL DEFAULT '',
    actor_user_id TEXT NOT NULL DEFAULT '',
    actor_name    TEXT NOT NULL DEFAULT '',
    request_id    TEXT NOT NULL DEFAULT '',
    message       TEXT NOT NULL DEFAULT '',
    started_at    TEXT NOT NULL,
    finished_at   TEXT
);

CREATE INDEX operations_started_at ON operations (started_at);
CREATE INDEX operations_object ON operations (object_type, object_id);

CREATE TABLE operation_steps (
    id            TEXT NOT NULL PRIMARY KEY,
    operation_id  TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
    position      INTEGER NOT NULL,
    name          TEXT NOT NULL,
    node_id       TEXT NOT NULL DEFAULT '',
    node_name     TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL,
    message       TEXT NOT NULL DEFAULT '',
    started_at    TEXT NOT NULL,
    finished_at   TEXT
);

CREATE INDEX operation_steps_operation ON operation_steps (operation_id, position);
