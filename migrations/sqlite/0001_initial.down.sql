-- 0001_initial (down)
--
-- Present for review and for the test harness. The migration runner never
-- applies down migrations automatically: rolling back a schema on a live DNS
-- control plane is a deliberate act, not a startup side effect.

DROP INDEX IF EXISTS audit_events_actor;
DROP INDEX IF EXISTS audit_events_object;
DROP INDEX IF EXISTS audit_events_occurred_at;
DROP TABLE IF EXISTS audit_events;
DROP INDEX IF EXISTS users_username_unique;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS instance;
