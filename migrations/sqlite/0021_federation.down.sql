-- Federation tables intentionally use forward-only production migrations.
-- Removing the appended instance/audit columns would require a SQLite table
-- rebuild and risks destroying durable audit history.
DROP TABLE IF EXISTS federation_nonces;
DROP TABLE IF EXISTS federation_offline_queue;
DROP TABLE IF EXISTS remote_local_access;
DROP TABLE IF EXISTS remote_resource_cache;
DROP TABLE IF EXISTS external_zone_access;
DROP TABLE IF EXISTS external_identity_routes;
DROP TABLE IF EXISTS external_identities;
DROP TABLE IF EXISTS federation_connections;
DROP TABLE IF EXISTS federation_credentials;
