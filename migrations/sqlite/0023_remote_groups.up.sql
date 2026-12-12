-- 0023_remote_groups
--
-- Federation directory projections now include groups and memberships so
-- permissions for controller users/groups are administered exclusively on the
-- authoritative target instance.

CREATE TABLE external_groups (
    id                   TEXT NOT NULL PRIMARY KEY,
    origin_instance_uuid TEXT NOT NULL,
    origin_group_id      TEXT NOT NULL,
    name                 TEXT NOT NULL DEFAULT '',
    description          TEXT NOT NULL DEFAULT '',
    active               INTEGER NOT NULL DEFAULT 1,
    global_access        TEXT NOT NULL DEFAULT '',
    last_sync_at         TEXT NOT NULL,
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE UNIQUE INDEX external_groups_origin
    ON external_groups (origin_instance_uuid, origin_group_id);

CREATE TABLE external_group_routes (
    group_id              TEXT NOT NULL REFERENCES external_groups(id) ON DELETE CASCADE,
    ingress_credential_id TEXT NOT NULL REFERENCES federation_credentials(id) ON DELETE CASCADE,
    path_json             TEXT NOT NULL DEFAULT '[]',
    sync_marker           TEXT NOT NULL DEFAULT '',
    last_sync_at          TEXT NOT NULL,
    PRIMARY KEY (group_id, ingress_credential_id)
);

CREATE INDEX external_group_routes_ingress
    ON external_group_routes (ingress_credential_id);

CREATE TABLE external_group_zone_access (
    group_id    TEXT NOT NULL REFERENCES external_groups(id) ON DELETE CASCADE,
    zone_id     TEXT NOT NULL REFERENCES zones(id) ON DELETE CASCADE,
    access      TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (group_id, zone_id)
);

CREATE TABLE external_identity_group_members (
    identity_id          TEXT NOT NULL REFERENCES external_identities(id) ON DELETE CASCADE,
    group_id             TEXT NOT NULL REFERENCES external_groups(id) ON DELETE CASCADE,
    ingress_credential_id TEXT NOT NULL REFERENCES federation_credentials(id) ON DELETE CASCADE,
    sync_marker          TEXT NOT NULL DEFAULT '',
    last_sync_at         TEXT NOT NULL,
    PRIMARY KEY (identity_id, group_id, ingress_credential_id)
);

CREATE INDEX external_identity_group_members_ingress
    ON external_identity_group_members (ingress_credential_id);

-- The human remote-permission UI no longer exposes read/write tiers. Preserve
-- existing grants by widening them to the single manage/global model.
UPDATE external_identities SET global_access = 'admin' WHERE global_access IN ('read', 'write');
UPDATE external_zone_access SET access = 'write' WHERE access = 'read';

-- Controller-side remote ACL rows belonged to the old intersection model.
-- Remote permissions are now authoritative only on the target instance.
DELETE FROM remote_zone_acl;
DELETE FROM remote_local_access;
