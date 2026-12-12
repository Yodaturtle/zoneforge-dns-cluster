-- 0003_auth_and_nodes (down)

DROP INDEX IF EXISTS nodes_name_unique;
DROP TABLE IF EXISTS nodes;
DROP INDEX IF EXISTS login_events_username;
DROP INDEX IF EXISTS login_events_occurred_at;
DROP TABLE IF EXISTS login_events;
DROP INDEX IF EXISTS sessions_expires_at;
DROP INDEX IF EXISTS sessions_user;
DROP INDEX IF EXISTS sessions_token_hash;
DROP TABLE IF EXISTS sessions;
