-- 0021_federation
--
-- Federation is a trust relationship between autonomous Zoneforge instances.
-- Incoming credentials are hashed, outgoing credentials are encrypted by the
-- application, external identities are projections rather than login accounts,
-- and route rows keep enough provenance for transitive cleanup.

ALTER TABLE instance ADD COLUMN instance_uuid TEXT NOT NULL DEFAULT '';

ALTER TABLE audit_events ADD COLUMN federation_connection_id TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN federation_origin_instance_uuid TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN federation_path TEXT NOT NULL DEFAULT '';

CREATE TABLE federation_credentials (
    id                   TEXT NOT NULL PRIMARY KEY,
    name                 TEXT NOT NULL,
    token_hash           TEXT NOT NULL,
    prefix               TEXT NOT NULL,
    peer_instance_uuid   TEXT NOT NULL DEFAULT '',
    peer_name            TEXT NOT NULL DEFAULT '',
    peer_version         TEXT NOT NULL DEFAULT '',
    protocol_version     INTEGER NOT NULL DEFAULT 1,
    created_by           TEXT NOT NULL DEFAULT '',
    last_used_at         TEXT,
    revoked_at           TEXT,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX federation_credentials_hash ON federation_credentials (token_hash);

CREATE TABLE federation_connections (
    id                   TEXT NOT NULL PRIMARY KEY,
    display_name         TEXT NOT NULL,
    base_url             TEXT NOT NULL,
    credential_ciphertext TEXT NOT NULL,
    remote_instance_uuid TEXT NOT NULL DEFAULT '',
    remote_name          TEXT NOT NULL DEFAULT '',
    remote_version       TEXT NOT NULL DEFAULT '',
    protocol_version     INTEGER NOT NULL DEFAULT 0,
    capabilities_json    TEXT NOT NULL DEFAULT '[]',
    status               TEXT NOT NULL DEFAULT 'unknown',
    last_success_at      TEXT,
    last_error           TEXT NOT NULL DEFAULT '',
    allow_cascade        INTEGER NOT NULL DEFAULT 1,
    created_by           TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX federation_connections_remote_uuid ON federation_connections (remote_instance_uuid) WHERE remote_instance_uuid <> '';

CREATE TABLE external_identities (
    id                   TEXT NOT NULL PRIMARY KEY,
    origin_instance_uuid TEXT NOT NULL,
    origin_user_id       TEXT NOT NULL,
    username             TEXT NOT NULL DEFAULT '',
    display_name         TEXT NOT NULL DEFAULT '',
    email                TEXT NOT NULL DEFAULT '',
    active               INTEGER NOT NULL DEFAULT 1,
    global_access        TEXT NOT NULL DEFAULT '',
    last_sync_at         TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX external_identities_origin ON external_identities (origin_instance_uuid, origin_user_id);

CREATE TABLE external_identity_routes (
    identity_id          TEXT NOT NULL REFERENCES external_identities(id) ON DELETE CASCADE,
    ingress_credential_id TEXT NOT NULL REFERENCES federation_credentials(id) ON DELETE CASCADE,
    path_json            TEXT NOT NULL DEFAULT '[]',
    sync_marker          TEXT NOT NULL DEFAULT '',
    last_sync_at         TEXT NOT NULL,
    PRIMARY KEY (identity_id, ingress_credential_id)
);

CREATE INDEX external_identity_routes_ingress ON external_identity_routes (ingress_credential_id);

CREATE TABLE external_zone_access (
    identity_id          TEXT NOT NULL REFERENCES external_identities(id) ON DELETE CASCADE,
    zone_id              TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    access               TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (identity_id, zone_id)
);

CREATE TABLE remote_resource_cache (
    id                   TEXT NOT NULL PRIMARY KEY,
    connection_id        TEXT NOT NULL REFERENCES federation_connections(id) ON DELETE CASCADE,
    actor_origin_uuid    TEXT NOT NULL,
    actor_user_id        TEXT NOT NULL,
    object_type          TEXT NOT NULL,
    remote_object_id     TEXT NOT NULL,
    route_json           TEXT NOT NULL DEFAULT '[]',
    origin_instance_uuid TEXT NOT NULL DEFAULT '',
    payload_json         TEXT NOT NULL,
    revision             TEXT NOT NULL DEFAULT '',
    fetched_at           TEXT NOT NULL,
    stale                INTEGER NOT NULL DEFAULT 0,
    UNIQUE (connection_id, actor_origin_uuid, actor_user_id, object_type, remote_object_id, route_json)
);

CREATE INDEX remote_resource_cache_actor ON remote_resource_cache (connection_id, actor_origin_uuid, actor_user_id, object_type);

CREATE TABLE remote_local_access (
    connection_id        TEXT NOT NULL REFERENCES federation_connections(id) ON DELETE CASCADE,
    user_id              TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    remote_zone_id       TEXT NOT NULL,
    access               TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    PRIMARY KEY (connection_id, user_id, remote_zone_id)
);

CREATE TABLE federation_offline_queue (
    id                   TEXT NOT NULL PRIMARY KEY,
    connection_id        TEXT NOT NULL REFERENCES federation_connections(id) ON DELETE CASCADE,
    actor_origin_uuid    TEXT NOT NULL,
    actor_user_id        TEXT NOT NULL,
    actor_name           TEXT NOT NULL DEFAULT '',
    actor_json           TEXT NOT NULL DEFAULT '{}',
    route_json           TEXT NOT NULL DEFAULT '[]',
    object_type          TEXT NOT NULL,
    remote_object_id     TEXT NOT NULL,
    operation            TEXT NOT NULL,
    payload_json         TEXT NOT NULL DEFAULT '',
    base_revision        TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'queued',
    attempts             INTEGER NOT NULL DEFAULT 0,
    result               TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE INDEX federation_offline_queue_status ON federation_offline_queue (status, created_at);

CREATE TABLE federation_nonces (
    credential_id        TEXT NOT NULL REFERENCES federation_credentials(id) ON DELETE CASCADE,
    nonce                TEXT NOT NULL,
    used_at              TEXT NOT NULL,
    PRIMARY KEY (credential_id, nonce)
);
