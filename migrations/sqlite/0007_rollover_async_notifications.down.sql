-- 0007_rollover_async_notifications (down)

DROP TABLE IF EXISTS notification_targets;
DROP TABLE IF EXISTS idempotency_keys;
DROP TABLE IF EXISTS dnssec_rollovers;
